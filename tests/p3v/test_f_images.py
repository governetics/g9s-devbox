#!/usr/bin/env python3
"""F — the VPN images: base image, local build script, release workflow.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS (named textual) — image/vpn/base/Dockerfile: the base and
   the mihomo binary source pinned by their multi-arch index digests (the
   measured values), the six apk pins, the COPY sources, the tini symlink,
   PYTHONPATH. Every Dockerfile of the six images: every `apk add` package
   carries an exact pin, no `latest`, no `privileged`, every COPY source
   exists in the repository, the children start FROM ${BASE_IMAGE} with the
   local base tag as the default. .dockerignore still excludes .env,
   secrets/, tests/, docs/ and re-includes exactly the manifest schema out
   of deploy/. The release workflow: the six image names match the
   Dockerfiles, the base is built first and the others FROM its tag of the
   run, nothing is pushed by a build step, the smoke of the build script
   runs on all six before the first push, and the publish decision is a
   copy of the devbox job's (texts compared, conditions compared).
2. MUTATION SELF-TESTS — every textual checker must go red on a broken
   copy: a dropped or altered digest, a dropped or altered package pin, a
   missing COPY source, `latest`, `privileged`, a widened or narrowed
   .dockerignore, a workflow that pushes without the decision of the devbox
   job, that skips the smoke, that renames a package, that runs the P3V
   suite without its dependencies.
3. BEHAVIOURAL — `bash -n` of the build script; its usage and its named
   refusals (unknown --only, a missing image under the given --tag/--prefix,
   which is the shape the release workflow calls it with); with a Docker
   daemon: the smoke-only mode on the base image built on this host, and the
   real build context of the repository root as a builder sees it after
   .dockerignore (a throwaway image that copies the whole context).

FR-10 (review wave 2): exit 3 of the suite passes the gate only by an
exhaustive allowlist. Pinned: the form of tests/p3v/not-proven-allowlist.txt
(every entry <module>:<probe> of a module of the suite, with a comment,
sorted, no duplicates); the option of the runner on a synthetic set of
modules (the real runner by path): a NOT PROVEN outside the list is exit 1,
an empty list fails everything, a listed entry not observed is
informational, an unreadable or malformed list is exit 2, an UNPROVEN module
cannot be listed — and behavioural mutations of the runner (broken copies
must fail the scenario that pins the rule). The suite step of both jobs
starts the runner with the option and the file, and both lines of the runner
reach the job summary.
FR-11: the dummy sidecar is a stand image — built and smoke-tested in the
job, never pushed (no push step names it; the digest report covers the five
published images and marks the dummy one); the build script checks that the
production sidecar images carry no dummy file and that the stand image does.

NOT PROVEN here: the build under linux/amd64 (the node), the workflow run
on the hosting (creation of the five packages, publication). The P3V suite
gates both jobs of the workflow before the first build: in an isolated venv,
exit 0 continues, exit 3 only by the allowlist, 1 and 2 fail the step, the
summary line of the runner reaches the job summary — pinned textually, by
structural mutations, and by executing the step's exit-code fork with a
double of the interpreter (which also answers `-m venv`).

STAGE A-2 (the control plane through the router):
- `DOCKER` is a command line (words), run through one array; its availability
  is measured by `info`, not by a lookup of the value on PATH (the node, where
  docker is reachable only as root, refused on `sudo -n docker`). Behavioural:
  the unmodified script runs in an explicit sandbox PATH (L-001) against the
  doubles docker and sudo (tests/fixtures/p3v/f) — the words of the command
  line, arguments with spaces arriving as one argument, the refusal of the
  daemon, and the mutation that brings `command -v` back.
- The smoke lists of the script equal the Python files the Dockerfiles put in
  the images (router_ctl.py, pty_driver.py included); the keeper's usage
  regex equals the USAGE line of route_init.py (the command `keep`); the
  import probes (router control process, supervisor package) are pinned with
  their watchdog.
- The control port is one constant declared in four files (vpnlib manifest,
  router control process, sidecar supervisor, devbox client); a mutation of
  each declaration goes red.
- The devbox job of the workflow smoke-tests the VPN control client of the
  built image (in place, compiles, "VPN is not enabled" with exit 5 without
  vpn.conf); .dockerignore excludes no COPY source of the seven images.
"""

import contextlib
import fnmatch
import glob
import importlib.util
import io
import os
import re
import shutil
import sys

from _harness import Harness, REPO_ROOT, FIXTURES, read, run, temp_dir, write_text

MODULE = "f_images"

DOCKERFILES = {
    "base": "image/vpn/base/Dockerfile",
    "router": "image/vpn/router/Dockerfile",
    "route-init": "image/vpn/route-init/Dockerfile",
    "openvpn": "image/vpn/sidecar/Dockerfile.openvpn",
    "cpyvpn": "image/vpn/sidecar/Dockerfile.cpyvpn",
    "dummy": "image/vpn/sidecar/Dockerfile.dummy",
}
CHILDREN = ("router", "route-init", "openvpn", "cpyvpn", "dummy")
BUILD_SCRIPT = os.path.join(REPO_ROOT, "scripts", "vpn-build-images.sh")
WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "release-image.yml")
DOCKERIGNORE = os.path.join(REPO_ROOT, ".dockerignore")
REQUIREMENTS = os.path.join(REPO_ROOT, "deploy", "vpn", "requirements.txt")
CONTEXT_PROBE_DOCKERFILE = os.path.join(FIXTURES, "f", "context-probe.Dockerfile")

# Measured read-only on 2026-12-15 (docker buildx imagetools inspect): the
# multi-arch index digests the build starts from.
ALPINE_IMAGE = "alpine:3.22"
ALPINE_INDEX_DIGEST = "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
MIHOMO_IMAGE = "metacubex/mihomo:v1.19.34"
MIHOMO_INDEX_DIGEST = "sha256:4c2495d705f152897a58eac410350f243835fd01ce2fe44949a571faa824d532"
BASE_APK_PINS = {
    "python3": "3.12.16-r0",
    "py3-yaml": "6.0.2-r0",
    "py3-jsonschema": "4.23.0-r0",
    "iproute2": "6.15.0-r0",
    "nftables": "1.1.3-r0",
    "tini": "0.19.0-r3",
}
REGISTRY = "ghcr.io/governetics/"
VPN_PACKAGE = REGISTRY + "g9s-devbox-vpn-"
LOCAL_BASE_TAG = "g9s-devbox-vpn-base:local"
SCHEMA_SRC = "deploy/vpn/manifest-v1.schema.json"

# An exact apk pin of the Alpine repositories: name=version-rN.
APK_PIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*=[0-9][0-9A-Za-z._:+~-]*-r[0-9]+$")

# Stage A-2. The devbox image is the seventh image of the repository: built
# by the devbox job of the workflow (and by hand on a stand), never by the
# build script — it is read here for its COPY sources and its smoke step.
DEVBOX_DOCKERFILE = "image/Dockerfile"
SEVEN_DOCKERFILES = dict(DOCKERFILES, devbox=DEVBOX_DOCKERFILE)
# The doubles of the build-script probes, run in an explicit sandbox PATH
# (L-001): docker (answers what the smoke expects of a built image, logs its
# argv) and sudo (the form of the node: DOCKER="sudo -n docker").
DOUBLES = os.path.join(FIXTURES, "f")
SANDBOX_TOOLS = ("cat", "sed", "head", "cut", "tr", "grep", "sort", "mktemp", "rm", "dirname")
# The control port of the control plane is one constant declared in four
# files (64 §4.1; the nft rule of the router and the entrypoint of devbox carry
# the same number as a literal — their own modules pin them).
CONTROL_PORT = 9900
CONTROL_PORT_FILES = (
    ("image/vpn/vpnlib/manifest.py", "CONTROL_PORT"),
    ("image/vpn/router/router_ctl.py", "CTL_PORT"),
    ("image/vpn/sidecar/supervisor.py", "CTL_PORT"),
    ("image/vpn-client/g9s-vpn", "CTL_PORT"),
)
KEEPER = "image/vpn/route-init/route_init.py"


# ---------------------------------------------------------------------------
# Parsers (text only: what a builder or a runner reads).
# ---------------------------------------------------------------------------

def without_comments(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def instructions(text):
    """[(verb, argument)] of a Dockerfile: comment lines dropped, line
    continuations joined (the form the builder sees)."""
    joined, buffer = [], ""
    for line in without_comments(text).splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        joined.append((buffer + line).strip())
        buffer = ""
    if buffer.strip():
        joined.append(buffer.strip())
    result = []
    for line in joined:
        if not line:
            continue
        match = re.match(r"([A-Za-z]+)\s+(.*)$", line, re.S)
        if match is None:
            result.append((line, ""))
            continue
        result.append((match.group(1).upper(), match.group(2).strip()))
    return result


def apk_add_packages(argument):
    """[token] of every `apk add` of a RUN argument (options and the name
    of a virtual package left out)."""
    tokens = []
    for segment in re.split(r"&&|\|\||;|\n|\|", argument):
        parts = segment.strip().split()
        if len(parts) < 2 or parts[0] != "apk" or parts[1] != "add":
            continue
        skip_next = False
        for token in parts[2:]:
            if skip_next:
                skip_next = False
                continue
            if token == "--virtual":
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            tokens.append(token)
    return tokens


def copy_sources(argument):
    """(stage or None, [sources], destination) of a COPY argument."""
    tokens = argument.split()
    stage = None
    while tokens and tokens[0].startswith("--"):
        option = tokens.pop(0)
        if option.startswith("--from="):
            stage = option[len("--from="):]
    return stage, [token.strip('"') for token in tokens[:-1]], tokens[-1].strip('"') if tokens else ""


def dockerfile_problems(name, text):
    """The textual violations of one of the six Dockerfiles (name → text)."""
    problems = []
    parsed = instructions(text)
    for verb, argument in parsed:
        if verb == "RUN":
            for token in apk_add_packages(argument):
                if not APK_PIN_RE.match(token):
                    problems.append("%s: apk add package %r is not an exact pin (name=version-rN)" % (name, token))
        if verb == "FROM":
            if re.search(r"(?<![\w-])latest(?![\w-])", argument):
                problems.append("%s: FROM names the moving tag latest" % name)
        if verb == "COPY":
            stage, sources, _dest = copy_sources(argument)
            if stage is None:
                for source in sources:
                    if any(char in source for char in "*?["):
                        continue
                    if not os.path.exists(os.path.join(REPO_ROOT, source)):
                        problems.append("%s: COPY source %s is not in the repository" % (name, source))
    for line in without_comments(text).splitlines():
        if re.search(r"(?i)\bprivileged\b", line):
            problems.append("%s: the word privileged appears outside a comment: %s" % (name, line.strip()[:80]))
    return problems


LATEST_RE = re.compile(r"(?<![\w-])latest(?![\w-])")


def latest_problem(text, name):
    """A Dockerfile / script / workflow text that names the moving tag
    `latest` outside a comment (the hosted runner label is not an image tag)."""
    for line in without_comments(text).splitlines():
        if LATEST_RE.search(line) and "ubuntu-latest" not in line:
            return "%s names the moving tag latest: %s" % (name, line.strip()[:80])
    return None


def base_problems(text):
    """The textual violations of the base Dockerfile against the measured
    pins: the index digests, the mihomo version, the six apk pins (exactly
    these), the COPY sources, the tini symlink, PYTHONPATH."""
    problems = list(dockerfile_problems("base", text))
    parsed = instructions(text)
    # The reference of a FROM: what precedes an `AS <stage>` suffix.
    froms = [re.split(r"(?i)\s+AS\s+", argument)[0].strip() for verb, argument in parsed if verb == "FROM"]
    if "%s@%s" % (ALPINE_IMAGE, ALPINE_INDEX_DIGEST) not in froms:
        problems.append("base: FROM %s@<index digest> is missing or differs from the measured digest" % ALPINE_IMAGE)
    if "%s@%s" % (MIHOMO_IMAGE, MIHOMO_INDEX_DIGEST) not in froms:
        problems.append("base: FROM %s@<index digest> is missing or differs from the measured digest" % MIHOMO_IMAGE)
    installed = {}
    for verb, argument in parsed:
        if verb == "RUN":
            for token in apk_add_packages(argument):
                package, _, version = token.partition("=")
                installed[package] = version
    if installed != BASE_APK_PINS:
        problems.append("base: apk pins %s differ from the measured set %s" % (installed, BASE_APK_PINS))
    copies = [(stage, sources, dest) for verb, argument in parsed if verb == "COPY"
              for stage, sources, dest in [copy_sources(argument)]]
    flat = [(stage, source, dest) for stage, sources, dest in copies for source in sources]
    if ("mihomo", "/mihomo", "/usr/local/bin/mihomo") not in flat:
        problems.append("base: the mihomo stage is not copied by COPY --from=mihomo /mihomo /usr/local/bin/mihomo")
    if (None, "image/vpn/vpnlib", "/usr/local/lib/g9svpn/vpnlib") not in flat:
        problems.append("base: vpnlib is not copied to /usr/local/lib/g9svpn/vpnlib")
    if (None, SCHEMA_SRC, "/usr/local/lib/g9svpn/manifest-v1.schema.json") not in flat:
        problems.append("base: the manifest schema is not copied beside the library")
    runs = [argument for verb, argument in parsed if verb == "RUN"]
    if not any("ln -s /sbin/tini /usr/bin/tini" in run for run in runs):
        problems.append("base: the symlink /usr/bin/tini -> /sbin/tini is missing")
    if "ENV PYTHONPATH=/usr/local/lib/g9svpn" not in [(verb + " " + argument) for verb, argument in parsed]:
        problems.append("base: ENV PYTHONPATH=/usr/local/lib/g9svpn is missing")
    if any(verb in ("ENTRYPOINT", "CMD") for verb, _argument in parsed):
        problems.append("base: the base image names an ENTRYPOINT or CMD (each image names its own)")
    return problems


def children_problem(name, text):
    """A child Dockerfile that does not start FROM ${BASE_IMAGE} with the
    local base tag as the default, or that carries a textual violation."""
    problems = dockerfile_problems(name, text)
    expected = "ARG BASE_IMAGE=%s\nFROM ${BASE_IMAGE}\n" % LOCAL_BASE_TAG
    if not without_comments(text).lstrip().startswith(expected):
        problems.append("%s: does not start with ARG BASE_IMAGE=%s / FROM ${{BASE_IMAGE}}" % (name, LOCAL_BASE_TAG))
    return problems


def copy_pairs(text):
    """[(source, destination)] of the COPY instructions of a Dockerfile that
    read the build context (no `--from=` stage, no glob in the source)."""
    pairs = []
    for verb, argument in instructions(text):
        if verb != "COPY":
            continue
        stage, sources, destination = copy_sources(argument)
        if stage is not None:
            continue
        for source in sources:
            if not any(char in source for char in "*?["):
                pairs.append((source, destination))
    return pairs


def dockerignore_pattern_matches(pattern, path):
    """Approximate .dockerignore match of one pattern against a path (as the
    detector of the P2 suite reads it: a directory pattern covers what is
    under it; a slash-free pattern also names a directory at the root)."""
    if pattern.endswith("/"):
        return path.startswith(pattern) or path == pattern.rstrip("/")
    if fnmatch.fnmatch(path, pattern):
        return True
    if "/" not in pattern:
        return fnmatch.fnmatch(path.split("/")[-1], pattern) or path.startswith(pattern + "/")
    return False


def dockerignore_excludes(text, path):
    """Whether .dockerignore ``text`` excludes ``path``: the last pattern that
    matches decides (`!` re-includes), as in the build itself."""
    excluded = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        negated = line.startswith("!")
        if dockerignore_pattern_matches(line[1:] if negated else line, path):
            excluded = not negated
    return excluded


def dockerignore_problems(text, sources=()):
    """The exclusions the devbox and VPN builds rely on, and the single
    re-inclusion (the manifest schema) out of deploy/. With ``sources``
    ((image, path) pairs of the COPY instructions of the seven images): no
    pattern may exclude one of them — the COPY of that image would fail."""
    problems = []
    patterns = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    for required in (".env", ".env.*", "secrets/", "tests/", "docs/", "deploy/"):
        if required not in patterns:
            problems.append(".dockerignore must exclude %r" % required)
    reopens = [line[len("!"):] for line in patterns if line.startswith("!")]
    if reopens != [SCHEMA_SRC]:
        problems.append(".dockerignore re-includes %s; exactly [%s] is allowed" % (reopens, SCHEMA_SRC))
    for image, source in sources:
        if dockerignore_excludes(text, source):
            problems.append(".dockerignore excludes %s, a COPY source of the %s image" % (source, image))
    return problems


def requirements_problem(text):
    """The pins of deploy/vpn/requirements.txt against the apk pins of the
    base image (the same PyYAML and jsonschema versions), or None."""
    wanted = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, _sep, version = line.partition("==")
            wanted[name.lower()] = version
    expected = {"pyyaml": BASE_APK_PINS["py3-yaml"].split("-r")[0],
                "jsonschema": BASE_APK_PINS["py3-jsonschema"].split("-r")[0]}
    if wanted != expected:
        return "requirements pins %s differ from the base image pins %s" % (wanted, expected)
    return None


# ---------------------------------------------------------------------------
# The release workflow (YAML: the two jobs compared step by step).
# ---------------------------------------------------------------------------

DECISION_STEPS = (
    "Resolve the version and the publish decision",
    "Refuse to publish without a valid version tag",
    "Secret scan of the checkout (pattern based, fail closed before a publish)",
    "Log in to the package registry",
)
IMAGE_ORDER = ("base",) + CHILDREN
# FR-11: the dummy sidecar is a stand image — built and smoke-tested, never pushed.
PUBLISHED_IMAGES = ("base", "router", "route-init", "openvpn", "cpyvpn")
SMOKE_CALL = 'bash scripts/vpn-build-images.sh --smoke-only --prefix ghcr.io/governetics/ --tag "$VERSION"'
VERSION_REF = "${{ steps.meta.outputs.version }}"
SHA_REF = "${{ steps.meta.outputs.sha }}"
PUBLISH_STEPS = ("Log in to the package registry", "Push the smoke-tested images", "Report the published digests")


def named_step(job, name):
    for step in job.get("steps") or []:
        if step.get("name") == name:
            return step
    return None


def names_index(steps, name):
    """The index of the step named ``name`` in a step list (ValueError when
    there is none — a mutation that did not apply is not a mutation)."""
    return [step.get("name") for step in steps].index(name)


def workflow_problems(data):
    """The violations of the release workflow against the contract of the
    devbox job (the same decision, tags and order) and the image set."""
    problems = []
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, dict) or "publish" not in jobs or "vpn-images" not in jobs:
        return ["the workflow must keep the job publish (devbox) and add the job vpn-images"]
    devbox, vpn = jobs["publish"], jobs["vpn-images"]
    for name in DECISION_STEPS:
        first, second = named_step(devbox, name), named_step(vpn, name)
        if first is None or second is None:
            problems.append("both jobs need the step %r" % name)
            continue
        keys = ("run", "if", "uses", "with", "env")
        if any(first.get(key) != second.get(key) for key in keys):
            problems.append("the step %r of vpn-images differs from the devbox job" % name)
    conditions = lambda job: sorted(step.get("if") for step in job.get("steps") or [] if step.get("if"))
    if conditions(devbox) != conditions(vpn):
        problems.append("the publish conditions of vpn-images %s differ from the devbox job %s"
                        % (conditions(vpn), conditions(devbox)))
    if vpn.get("runs-on") != devbox.get("runs-on") or vpn.get("uses") or vpn.get("needs"):
        problems.append("vpn-images must be a plain job of the same runner as the devbox job (no needs, no reusable workflow)")
    steps = vpn.get("steps") or []
    builds = [(index, step) for index, step in enumerate(steps)
              if str(step.get("uses") or "").startswith("docker/build-push-action")]
    files = [(step.get("with") or {}).get("file") for _index, step in builds]
    if files != [DOCKERFILES[name] for name in IMAGE_ORDER]:
        problems.append("the build steps build %s; expected, in this order, %s"
                        % (files, [DOCKERFILES[name] for name in IMAGE_ORDER]))
        return problems
    for name, (index, step) in zip(IMAGE_ORDER, builds):
        with_block = step.get("with") or {}
        if with_block.get("push") is not False or with_block.get("load") is not True:
            problems.append("the build step of %s must load and push nothing (push: false, load: true)" % name)
        if with_block.get("platforms") != "linux/amd64" or with_block.get("context") != ".":
            problems.append("the build step of %s must build linux/amd64 from the repository root" % name)
        expected_tags = sorted([VPN_PACKAGE + name + ":" + VERSION_REF, VPN_PACKAGE + name + ":sha-" + SHA_REF])
        # One tag per line (the ${{ }} expressions contain spaces).
        tags = [line.strip() for line in str(with_block.get("tags") or "").splitlines() if line.strip()]
        if sorted(tags) != expected_tags:
            problems.append("the tags of %s differ from the version and sha- tags of the devbox job" % name)
        if name == "base":
            if "build-args" in with_block:
                problems.append("the base build takes no build argument")
            continue
        expected_arg = "BASE_IMAGE=%sbase:%s" % (VPN_PACKAGE, VERSION_REF)
        if str(with_block.get("build-args") or "").strip() != expected_arg:
            problems.append("%s must be built FROM the base tag of this run (%s)" % (name, expected_arg))
        if index < builds[0][0]:
            problems.append("%s is built before the base image" % name)
    # The builder of this job is the daemon's own (the docker driver): the child
    # images take "FROM the base tag of this run" from the image the previous
    # step loaded, not from the registry, where nothing has published the base
    # yet. The first publication run of the VPN images failed on the anonymous
    # token of the container driver (403 for the not yet existing package); the
    # docker driver has no GHA cache export, so no build step of this job carries one.
    setup = named_step(vpn, "Set up Docker Buildx")
    if setup is None or (setup.get("with") or {}).get("driver") != "docker":
        problems.append("the vpn-images job must build with the docker driver: the base tag of this run is resolved "
                        "from the daemon's image store, the registry has no base before the first push")
    if any("cache-to" in (step.get("with") or {}) or "cache-from" in (step.get("with") or {}) for _index, step in builds):
        problems.append("no build step of vpn-images may carry a GHA cache (the docker driver has no cache export)")
    smoke_at = [index for index, step in enumerate(steps) if SMOKE_CALL in str(step.get("run") or "")]
    if len(smoke_at) != 1:
        problems.append("exactly one step must run the smoke of the build script (%s)" % SMOKE_CALL)
        return problems
    pushes = [index for index, step in enumerate(steps) if "docker push" in str(step.get("run") or "")]
    if not pushes or min(pushes) < smoke_at[0] or smoke_at[0] < builds[-1][0]:
        problems.append("the smoke must run after the last build and before the first push")
    for name in PUBLISH_STEPS:
        step = named_step(vpn, name)
        if step is None:
            problems.append("vpn-images needs the step %r" % name)
            continue
        if step.get("if") != "steps.meta.outputs.push == 'true'":
            problems.append("the step %r of vpn-images is not gated by the publish decision" % name)
        if steps.index(step) < smoke_at[0]:
            problems.append("the publish step %r runs before the smoke" % name)
    # FR-11: five images are pushed; the dummy stand image is built and
    # smoke-tested in the job and is never pushed (named in the report only).
    push_text = "\n".join(str(step.get("run") or "") for step in steps if "docker push" in str(step.get("run") or ""))
    loop = re.search(r"for name in ([a-z0-9 -]+); do", push_text)
    looped = loop.group(1).split() if loop else []
    if looped != list(PUBLISHED_IMAGES):
        problems.append("the push step loops over %s; expected exactly the five published images %s"
                        % (looped, list(PUBLISHED_IMAGES)))
    for reference in (VPN_PACKAGE + "$name:$VERSION", VPN_PACKAGE + "$name:sha-$SHA"):
        if 'docker push "%s"' % reference not in push_text:
            problems.append("the push step does not push %s" % reference)
    if "dummy" in push_text or "g9s-devbox-vpn-dummy" in push_text:
        problems.append("the push step names the dummy stand image: it is never published")
    report_steps = [step for step in steps if step.get("name", "").lower().startswith("report the published")]
    report_text = str(report_steps[0].get("run") or "") if report_steps else ""
    if not report_steps or "imagetools inspect" not in report_text or "GITHUB_STEP_SUMMARY" not in report_text:
        problems.append("the report step must list the digests of the images (imagetools inspect) in the step summary")
    report_loop = re.search(r"for name in ([a-z0-9 -]+); do", report_text)
    if (report_loop.group(1).split() if report_loop else []) != list(PUBLISHED_IMAGES):
        problems.append("the digest report must cover exactly the five published images")
    if VPN_PACKAGE + "dummy:$VERSION" not in report_text or "stand only, not published" not in report_text:
        problems.append("the report must name the dummy image as stand only, not published")
    return problems


# The manager's decision on work order F, item 3 (a): the suite gates BOTH
# jobs before the first build; exit 0 and 3 continue, 1 and 2 fail; the
# summary line of the runner reaches the job summary.
P3V_STEP_NAME = "Run the P3V test suite (exit 0 and 3 continue, 1 and 2 fail)"
# FR-10: exit 3 continues only when every NOT PROVEN of the run is in this file.
ALLOWLIST_OPTION = "--not-proven-allowlist"
ALLOWLIST_FILE = "tests/p3v/not-proven-allowlist.txt"
ALLOWLIST_PATH = os.path.join(REPO_ROOT, ALLOWLIST_FILE)
PUBLISH_STEP_NAMES = (
    "Check out the exact commit",
    "Resolve the version and the publish decision",
    "Refuse to publish without a valid version tag",
    "Secret scan of the checkout (pattern based, fail closed before a publish)",
    P3V_STEP_NAME,
    "Set up Docker Buildx",
    "Build the image and load it (nothing is pushed yet)",
    "Smoke-test the built image",
    "Smoke-test the VPN control client of the built image",
    "Log in to the package registry",
    "Push the smoke-tested image",
    "Report the published digest",
)
VPN_STEP_NAMES = PUBLISH_STEP_NAMES[:6] + (
    "Build the base image and load it (nothing is pushed yet)",
    "Build the router image and load it (FROM the base tag of this run)",
    "Build the route-init image and load it (FROM the base tag of this run)",
    "Build the OpenVPN sidecar image and load it (FROM the base tag of this run)",
    "Build the cpyvpn sidecar image and load it (FROM the base tag of this run)",
    "Build the dummy sidecar image and load it (FROM the base tag of this run)",
    "Smoke-test the built images",
    "Log in to the package registry",
    "Push the smoke-tested images",
    "Report the published digests",
)
PUBLISH_GATED = ("Refuse to publish without a valid version tag",
                 "Secret scan of the checkout (pattern based, fail closed before a publish)",
                 "Log in to the package registry", "Push the smoke-tested image",
                 "Report the published digest")
PUBLISH_GATE = "steps.meta.outputs.push == 'true'"


def suite_steps(data):
    """{job name: (index, step)} of the steps that run tests/test_p3v.py."""
    found = {}
    if isinstance(data, dict):
        for job_name, job in (data.get("jobs") or {}).items():
            for index, step in enumerate(job.get("steps") or []):
                if "tests/test_p3v.py" in str(step.get("run") or ""):
                    found[job_name] = (index, step)
    return found


# The suite runs on an isolated venv (the manager's decision on the PEP 668
# risk): the venv is created in the step, the pinned requirements go into
# it, and the suite is started by the interpreter of that venv — never by
# the system interpreter.
VENV_CREATE_RE = re.compile(r'^\s*python3 -m venv "(\$\{?\w+\}?)(/[\w.-]+)?"\s*$', re.M)
SYSTEM_SUITE_RE = re.compile(r'^\s*python3?(?: -\S+)? tests/test_p3v\.py\b', re.M)


def venv_problem(text):
    """None when the step creates a venv, installs deploy/vpn/requirements.txt
    into it and starts the suite with the interpreter of that venv; else the
    problem."""
    created = VENV_CREATE_RE.search(text)
    if created is None:
        return "the step does not create an isolated venv (python3 -m venv)"
    interpreter = '"%s%s/bin/python"' % (created.group(1), created.group(2) or "")
    if ('%s -m pip install -r deploy/vpn/requirements.txt' % interpreter) not in text:
        return "deploy/vpn/requirements.txt is not installed by the interpreter of the venv"
    if ('%s tests/test_p3v.py' % interpreter) not in text:
        return "the suite is not started by the interpreter of the venv"
    if SYSTEM_SUITE_RE.search(text):
        return "the suite is started by the system interpreter"
    return None


def suite_problem(data):
    """None when both jobs run the P3V suite the same way: one unconditional
    step in each, before the first build step, in an isolated venv with the
    pinned requirements, exit codes 0 and 3 both green, the summary line of
    the runner in the job summary; else the problem."""
    if not isinstance(data, dict):
        return "the workflow is not a YAML mapping"
    jobs = data.get("jobs") or {}
    found = suite_steps(data)
    if set(found) != {"publish", "vpn-images"}:
        return "the P3V suite must run in exactly the jobs publish and vpn-images; found in %s" % sorted(found)
    texts = []
    for job_name in ("publish", "vpn-images"):
        index, step = found[job_name]
        steps = jobs[job_name].get("steps") or []
        text = str(step.get("run") or "")
        first_build = next((i for i, other in enumerate(steps)
                            if "build-push-action" in str(other.get("uses") or "")
                            or "docker build" in str(other.get("run") or "")), len(steps))
        if index > first_build:
            return "%s: the P3V suite runs after the first build step" % job_name
        if step.get("if"):
            return "%s: the P3V suite step is conditional" % job_name
        problem = venv_problem(text)
        if problem is not None:
            return "%s: %s" % (job_name, problem)
        # FR-10: the gate is an exhaustive allowlist — the runner is started
        # with the file, and its allowlist line reaches the job summary and
        # is required (a runner without the gate must not pass the step).
        if ('tests/test_p3v.py %s %s' % (ALLOWLIST_OPTION, ALLOWLIST_FILE)) not in text:
            return "%s: the suite is not started with %s %s" % (job_name, ALLOWLIST_OPTION, ALLOWLIST_FILE)
        block = re.search(r'\{\n(.*?)\} >> "\$GITHUB_STEP_SUMMARY"', text, re.S)
        if block is None or "${line" not in block.group(1) or "${gate" not in block.group(1):
            return "%s: the summary line and the allowlist line of the runner must both reach the job summary" % job_name
        if not re.search(r'\[ -z "\$line" \] \|\| \[ -z "\$gate" \]', text):
            return "%s: a missing summary or allowlist line does not fail the step" % job_name
        if not (re.search(r"-ne 0\b", text) and re.search(r"-ne 3\b", text)):
            return "%s: exit codes 0 and 3 are not both green in the suite step" % job_name
        texts.append(text)
    if texts[0] != texts[1]:
        return "the P3V suite step differs between the jobs"
    return None


def order_problem(data):
    """None when both jobs keep their steps by name and order (the devbox job
    gained exactly two steps: the suite before the builder, the client smoke
    after the image smoke) and the gated steps of the devbox job are exactly
    the five publish steps with their one gate."""
    if not isinstance(data, dict):
        return "the workflow is not a YAML mapping"
    jobs = data.get("jobs") or {}
    problems = []
    devbox_steps = (jobs.get("publish") or {}).get("steps") or []
    names = [step.get("name") for step in devbox_steps]
    if names != list(PUBLISH_STEP_NAMES):
        problems.append("the steps of the devbox job are %s" % names)
    gated = {step.get("name") for step in devbox_steps if step.get("if")}
    gates = {step.get("if") for step in devbox_steps if step.get("if")}
    if gated != set(PUBLISH_GATED) or gates != {PUBLISH_GATE}:
        problems.append("the gated steps of the devbox job are %s with the gates %s" % (sorted(gated), sorted(gates)))
    vpn_names = [step.get("name") for step in (jobs.get("vpn-images") or {}).get("steps") or []]
    if vpn_names != list(VPN_STEP_NAMES):
        problems.append("the steps of vpn-images are %s" % vpn_names)
    return "; ".join(problems) or None


def triggers_problem(data):
    """None when the workflow keeps its two triggers (a push of tags v* and
    the manual dispatch with its two inputs). PyYAML reads the bare key `on`
    as the boolean True."""
    if not isinstance(data, dict):
        return "the workflow is not a YAML mapping"
    on = data.get("on", data.get(True))
    if not isinstance(on, dict) or set(on) != {"push", "workflow_dispatch"}:
        return "the triggers are %s; expected exactly a push of tags and workflow_dispatch" % (on,)
    if (on.get("push") or {}) != {"tags": ["v*"]}:
        return "the push trigger changed: %s" % (on.get("push"),)
    dispatch = on.get("workflow_dispatch") or {}
    if set(dispatch.get("inputs") or {}) != {"version", "push"}:
        return "the manual dispatch inputs changed: %s" % sorted(dispatch.get("inputs") or {})
    return None


# Stage A-2: the devbox image carries the VPN control client of the dev user's
# terminal (Amendment A-7). The devbox job smoke-tests it on the built image.
BUILD_STEP = "Build the image and load it (nothing is pushed yet)"
IMAGE_SMOKE_STEP = "Smoke-test the built image"
LOGIN_STEP = "Log in to the package registry"
CLIENT_SMOKE_STEP = "Smoke-test the VPN control client of the built image"
CLIENT_SMOKE_REF = "${{ env.IMAGE }}:${{ steps.meta.outputs.version }}"
# (fact, the text of the step that checks it)
CLIENT_SMOKE_NEEDLES = (
    ("the client is in place and executable", "test -x /usr/local/bin/g9s-vpn"),
    ("the client is root-owned with mode 0755",
     '[ "$(stat -c "%u:%g %a" /usr/local/bin/g9s-vpn)" = "0:0 755" ]'),
    ("the client compiles under the interpreter of the image", "python3 -m py_compile /usr/local/bin/g9s-vpn"),
    ("without vpn.conf the client exits with code 5", '[ "$rc" -eq 5 ]'),
    ("without vpn.conf the client says VPN is not enabled", '*"VPN is not enabled"*'),
)


def client_smoke_problem(data):
    """None when the devbox job smoke-tests the VPN control client of the
    built image: exactly one ungated step after the image smoke and before
    the first publish step, on the image of this run, in a throwaway
    container, checking the facts; else the problem."""
    if not isinstance(data, dict):
        return "the workflow is not a YAML mapping"
    steps = ((data.get("jobs") or {}).get("publish") or {}).get("steps") or []
    names = [step.get("name") for step in steps]
    if names.count(CLIENT_SMOKE_STEP) != 1:
        return "the devbox job needs exactly one step %r (found %d)" % (CLIENT_SMOKE_STEP, names.count(CLIENT_SMOKE_STEP))
    index = names.index(CLIENT_SMOKE_STEP)
    step = steps[index]
    if step.get("if"):
        return "the client smoke step is conditional: the image is smoke-tested on every build, published or not"
    for before in (BUILD_STEP, IMAGE_SMOKE_STEP):
        if before not in names or names.index(before) > index:
            return "the client smoke step runs before %r" % before
    if LOGIN_STEP not in names or names.index(LOGIN_STEP) < index:
        return "the client smoke step runs after %r: the smoke precedes every publish step" % LOGIN_STEP
    if (step.get("env") or {}).get("REF") != CLIENT_SMOKE_REF:
        return "the client smoke step must run on the image of this run (env REF: %s)" % CLIENT_SMOKE_REF
    text = str(step.get("run") or "")
    if "docker run --rm" not in text:
        return "the client smoke step must run a throwaway container of the image (docker run --rm)"
    missing = [fact for fact, needle in CLIENT_SMOKE_NEEDLES if needle not in text]
    if missing:
        return "the client smoke step lost: %s" % missing
    return None


def copy_data(data):
    import copy
    return copy.deepcopy(data)


def load_workflow(text):
    yaml = import_yaml()
    return yaml.safe_load(text) if yaml else None


def import_yaml():
    try:
        import yaml
    except ImportError:
        return None
    return yaml


# ---------------------------------------------------------------------------
# The build script (text) and its behaviour.
# ---------------------------------------------------------------------------

GOLDEN_ROUTER = "b/router-config.golden.yaml"
GOLDEN_FRONT = "d/golden/front-dummy.yaml"
SCRIPT_PINS = (
    ("the build order base first", 'IMAGES="base router route-init openvpn cpyvpn dummy"'),
    ("the mihomo version pin", r"MIHOMO_VERSION_RE='v1\.19\.34'"),
    ("T14: the golden router configuration is tested by mihomo of the router image",
     'probe "$name" mihomo-config-test expect_output'),
    ("T14: the golden front configuration is tested by mihomo of the dummy image",
     'probe "$name" mihomo-config-test-front expect_output'),
    ("the answer of mihomo -t is checked, not only its exit code", "expect_output 'test is successful'"),
    ("route-init: the usage without a command is exit 2", "usage-without-command expect_status 2"),
    ("A-2: route-init: the usage regex of the keeper names the command keep",
     r"'^usage: route_init\.py \{keep\|enable\|disable\|status\|readback\}'"),
    ("A-2: route-init: the command keep refuses by name without the router address",
     'probe "$name" keep-refuses-without-router expect_status 1'),
    ("A-2: route-init: the healthcheck command (the entrypoint with status) answers a named refusal",
     'probe "$name" healthcheck-refuses-without-state expect_status 1'),
    ("A-2: router: the control process is imported, never started",
     'probe "$name" router-ctl-imports expect_output'),
    ("A-2: sidecars: the supervisor package is imported, never started",
     'probe "$name" supervisor-imports expect_output'),
    ("A-2: the import probes run behind the watchdog of the image",
     'run_in "$name" timeout 20 python3 -I -c'),
    ("FR-11: a production sidecar image carries no dummy file", 'probe "$name" no-dummy-files expect_output'),
    ("FR-11: the dummy driver, its directory and the Dockerfiles are what a production image must lack",
     '"$sidecar/adapters/dummy.py" "$sidecar/dummy" "$sidecar"/Dockerfile.*'),
    ("FR-11: the OpenVPN image gets that check",
     'smoke_production_sidecar "$name"\n    probe "$name" openvpn-version'),
    ("FR-11: the cpyvpn image gets that check",
     'smoke_production_sidecar "$name"\n    probe "$name" cpyvpn-import'),
    ("FR-11: the stand image carries the dummy driver", 'probe "$name" dummy-driver-in-place expect_output'),
    ("FR-11: the control tool of the stand is reachable by name (the stand: not found in $PATH)",
     'readlink -f "$(command -v g9s-dummy-ctl)"'),
    ("strict mode", "set -eu -o pipefail"),
    ("the named refusal line", 'echo "$PROG: FATAL: $*" >&2'),
    ("the program name of the refusal", "PROG=vpn-build-images"),
    ("the Dockerfile path is absolute (the caller's directory is not the context)",
     '-f "$REPO_ROOT/$dockerfile" -t "$(image_ref "$name")"'),
    ("the mode the release workflow calls", "--smoke-only)"),
    ("the registry prefix option", "--prefix)"),
    ("the platform option", "--platform)"),
    ("the one-image option", "--only)"),
)


def script_problems(text):
    problems = []
    for label, needle in SCRIPT_PINS:
        if needle not in text:
            problems.append("the build script lost: %s" % label)
    for package, version in sorted(BASE_APK_PINS.items()):
        if "%s-%s" % (package, version) not in text:
            problems.append("the build script does not check the installed pin %s-%s" % (package, version))
    run_in = re.search(r"run_in\(\) \{\n(.*?)\n\}", text, re.S)
    if run_in is None or "PLATFORM_OPTS" not in run_in.group(1):
        problems.append("run_in does not pass the platform option: a smoke could run another architecture than the build")
    for golden in (GOLDEN_ROUTER, GOLDEN_FRONT):
        if golden not in text:
            problems.append("the build script does not name the golden configuration %s" % golden)
    problem = docker_command_line_problem(text)
    if problem is not None:
        problems.append(problem)
    return problems


def docker_command_line_problem(text):
    """None when DOCKER is a command line: split into the array DOCKER_CMD by
    `read -r -a`, every docker call made through that array, the availability
    measured by running `info` (a node where docker is reachable only as
    root: DOCKER="sudo -n docker"); else the problem."""
    if 'read -r -a DOCKER_CMD <<<"$DOCKER"\n' not in text:
        return "the build script does not split DOCKER into words (read -r -a DOCKER_CMD)"
    unsplit = re.findall(r'"\$DOCKER"', text)
    if len(unsplit) != 1:
        return "the build script runs docker through the unsplit value: %d call(s) of \"$DOCKER\" besides the read" % (len(unsplit) - 1)
    if 'command -v "$DOCKER"' in text:
        return "the availability of DOCKER is looked up on PATH (command -v), not measured by info"
    if '"${DOCKER_CMD[@]}" info' not in text:
        return "the availability of DOCKER is not measured by running info through the array"
    return None


def function_body(text, name):
    """The body of a shell function ``name() {`` ... ``}`` of a script, or
    None when there is no such function."""
    match = re.search(r"^%s\(\) \{\n(.*?)^\}" % re.escape(name), text, re.S | re.M)
    return match.group(1) if match else None


def join_continuations(text):
    """Lines ending in a backslash joined (the form bash reads)."""
    return re.sub(r"\\\n[ \t]*", " ", text)


def compile_check_files(body):
    """[file] of the `compile_check "$name" FILE...` call of a function body
    (the arguments as written), or None when the body has no such call."""
    match = re.search(r'compile_check "\$name"(.*)$', join_continuations(body or ""), re.M)
    return match.group(1).split() if match else None


def sidecar_sources(script, name):
    """[file] the build script compiles in the sidecar image ``name`` — the
    output of its function sidecar_sources, executed by bash; None when the
    function is missing or answers nothing."""
    body = function_body(script, "sidecar_sources")
    bash = shutil.which("bash")
    if body is None or bash is None:
        return None
    work = temp_dir()
    try:
        path = os.path.join(work, "sidecar_sources.sh")
        write_text(path, 'die() { echo "die: $*" >&2; return 1; }\nsidecar_sources() {\n' + body + '}\n')
        proc = run([bash, "-c", '. "$1"; sidecar_sources "$2"', "bash", path, name], timeout=30)
        files = [line for line in proc.stdout.split("\n") if line]
        return files if proc.returncode == 0 and files else None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def is_python_file(path):
    """A Python source by extension or by the interpreter of its shebang."""
    if path.endswith(".py"):
        return True
    try:
        with open(path, "r", encoding="utf-8") as handle:
            first = handle.readline()
    except OSError:
        return False
    return first.startswith("#!") and "python" in first


def image_python_files(name, text):
    """[path in the image] of the Python files a Dockerfile places in the
    image: the list of its own compile step when it has one (the sidecar
    Dockerfiles), else every COPY source that is a Python file (by extension
    or by its shebang) at its destination."""
    for verb, argument in instructions(text):
        if verb != "RUN" or "compile(" not in argument:
            continue
        # The files are the arguments after the program of the compile step
        # (a `chmod` of the same RUN names other paths).
        _head, separator, tail = argument.partition("sys.argv[1:]]")
        if separator:
            return re.findall(r"(/usr/local/lib/g9svpn/\S+)", tail)
    files = []
    for source, destination in copy_pairs(text):
        if is_python_file(os.path.join(REPO_ROOT, source)):
            files.append(destination if not destination.endswith("/") else destination + os.path.basename(source))
    return files


def smoke_lists_problem(script, texts):
    """None when the compile list of each image's smoke is exactly the set of
    Python files its Dockerfile places in the image (the router, route-init
    and the three sidecars); else the problem."""
    problems = []
    for name, function in (("router", "smoke_router"), ("route-init", "smoke_route_init")):
        files = compile_check_files(function_body(script, function))
        expected = image_python_files(name, texts[name])
        if files is None or sorted(files) != sorted(expected):
            problems.append("%s: the smoke compiles %s; its Dockerfile puts %s in the image"
                            % (name, files, expected))
    for name in ("openvpn", "cpyvpn", "dummy"):
        files = sidecar_sources(script, name)
        expected = image_python_files(name, texts[name])
        if files is None or sorted(files) != sorted(expected):
            problems.append("%s: the smoke compiles %s; its Dockerfile puts %s in the image"
                            % (name, files, expected))
    return "; ".join(problems) or None


def ere_escape(text):
    """A literal text as an extended regular expression (the escapes grep -E
    reads: `. { } | ( ) [ ] ? * + ^ $ \\`)."""
    return re.sub(r"([\\.\[\]{}()|*?+^$])", r"\\\1", text)


def keeper_usage_problem(script, keeper_text):
    """None when the usage regex of the keeper's smoke (the probe
    usage-without-command) is the USAGE line of route_init.py, escaped and
    anchored at the start of a line; else the problem."""
    usage = re.search(r'^USAGE = "(usage: route_init\.py \{[^}"]+\})', keeper_text, re.M)
    if usage is None:
        return "route_init.py does not declare its USAGE line in the form 'usage: route_init.py {...}'"
    expected = "'^%s'" % ere_escape(usage.group(1))
    body = join_continuations(function_body(script, "smoke_route_init") or "")
    match = re.search(r"usage-without-command expect_status 2\s+('[^'\n]+')", body)
    if match is None:
        return "the smoke of route-init lost the probe usage-without-command with its regex"
    if match.group(1) != expected:
        return "the usage regex of the keeper's smoke is %s; the USAGE line of route_init.py asks for %s" % (match.group(1), expected)
    return None


def declared_port(text, name):
    """The value of the module-level ``<name> = <integer>`` of a file, or None
    when the file does not declare it exactly once."""
    found = re.findall(r"^%s = (\d+)$" % re.escape(name), text, re.M)
    return int(found[0]) if len(found) == 1 else None


def control_port_problem(texts):
    """None when the control port is declared exactly once in each of the four
    files and all four declare the one constant; else the problem."""
    ports = dict((path, declared_port(text, name)) for path, name in CONTROL_PORT_FILES
                 for text in [texts.get(path, "")])
    undeclared = sorted(path for path, port in ports.items() if port is None)
    if undeclared:
        return "the control port is not declared exactly once in %s" % undeclared
    if set(ports.values()) != {CONTROL_PORT}:
        return "the control port declarations %s are not the one constant %d" % (ports, CONTROL_PORT)
    return None


def mutated(text, old, new):
    """A broken copy of ``text``; a replacement that does not apply is not
    a mutation (ValueError, as in _harness.mutated_file)."""
    if old not in text:
        raise ValueError("mutation target not found: %r" % old)
    return text.replace(old, new, 1)


def docker_daemon(harness):
    """The docker CLI path when the daemon answers, else None (reported)."""
    docker = shutil.which("docker")
    if docker is None:
        harness.not_proven("docker-cli", "docker is not on PATH")
        return None
    info = run([docker, "info"], timeout=60)
    if info.returncode != 0:
        harness.not_proven("docker-daemon", "docker info failed: %s" % " ".join(info.stderr.split())[:200])
        return None
    return docker


def context_listing(harness, docker):
    """The files of the real build context of the repository root (after
    .dockerignore), seen from a throwaway image that copies it all; None
    when the probe could not run."""
    tag = "g9s-devbox-vpn-f-context-probe:%d" % os.getpid()
    try:
        build = run([docker, "build", "--progress=plain", "-f", CONTEXT_PROBE_DOCKERFILE, "-t", tag, REPO_ROOT], timeout=600)
        if build.returncode != 0:
            harness.fail("behavior-build-context", "the context probe did not build: %s" % " ".join(build.stderr.split())[-300:])
            return None
        listing = run([docker, "run", "--rm", "--entrypoint", "sh", tag, "-ec",
                       "find /ctx -type f | sed 's|^/ctx/||' | sort"], timeout=120)
        if listing.returncode != 0:
            harness.fail("behavior-build-context", "the context probe did not list: %s" % " ".join(listing.stderr.split())[-300:])
            return None
        return [line for line in listing.stdout.split("\n") if line]
    finally:
        run([docker, "rmi", "-f", tag], timeout=120)


def script_run(args, timeout=300):
    bash = shutil.which("bash") or "/bin/bash"
    return run([bash, BUILD_SCRIPT] + list(args), timeout=timeout)


# ---------------------------------------------------------------------------
# Stage A-2: the build script through the doubles docker and sudo in an
# explicit sandbox PATH (L-001). No daemon is needed: the double answers what
# the smoke expects of a built image and logs the argv of every call.
# ---------------------------------------------------------------------------

BASH = "/bin/bash" if os.path.exists("/bin/bash") else None


def sandbox_dir(name):
    """(base, box): the sandbox PATH ``box`` with the doubles docker and sudo
    and symlinks to exactly the tools the build script calls — nothing else
    is reachable; or (None, missing tools)."""
    base = temp_dir()
    box = os.path.join(base, "sandbox")
    os.mkdir(box)
    for double in ("docker", "sudo"):
        shutil.copyfile(os.path.join(DOUBLES, double), os.path.join(box, double))
        os.chmod(os.path.join(box, double), 0o755)
    missing = []
    for tool in SANDBOX_TOOLS:
        real = shutil.which(tool)
        if real is None:
            missing.append(tool)
        else:
            os.symlink(real, os.path.join(box, tool))
    if missing:
        shutil.rmtree(base, ignore_errors=True)
        return None, missing
    return base, box


def read_calls(path):
    """[[argument]] of every call the docker double logged: one argument per
    NUL-terminated field, one extra NUL after each call."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return []
    calls, current = [], []
    for field in data.split(b"\0"):
        if field == b"":
            if current:
                calls.append(current)
                current = []
        else:
            current.append(field.decode("utf-8", "replace"))
    if current:
        calls.append(current)
    return calls


def sandbox_run(box, args, docker="sudo -n docker", env_extra=None, script=None):
    """(process, calls) of the build script (``script``, or the real one) run
    by /bin/bash with the sandbox PATH as its only PATH, from a directory
    that is not the repository (the script finds its root by itself)."""
    log = os.path.join(os.path.dirname(box), "calls.log")
    if os.path.exists(log):
        os.remove(log)
    env = {"PATH": box, "LC_ALL": "C", "HOME": box, "P3V_F_LOG": log}
    if docker is not None:
        env["DOCKER"] = docker
    env.update(env_extra or {})
    proc = run([BASH, script or BUILD_SCRIPT] + list(args), cwd=os.path.dirname(box), env=env, timeout=300)
    return proc, read_calls(log)


def script_tree(base, script_text):
    """A copy of the build script (``script_text``) under <base>/scripts/,
    with the repository files it reads beside it by symlink (.dockerignore,
    the six Dockerfiles, the two golden configurations) — the script resolves
    the repository root from its own path. Returns the path of the copy."""
    os.makedirs(os.path.join(base, "scripts"))
    target = os.path.join(base, "scripts", "vpn-build-images.sh")
    write_text(target, script_text)
    relatives = [".dockerignore"] + list(DOCKERFILES.values()) + [
        os.path.join("tests", "fixtures", "p3v", GOLDEN_ROUTER),
        os.path.join("tests", "fixtures", "p3v", GOLDEN_FRONT)]
    for relative in relatives:
        link = os.path.join(base, relative)
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink(os.path.join(REPO_ROOT, relative), link)
    return target


def option_value(call, option):
    """The argument after ``option`` in a logged call, or None."""
    return call[call.index(option) + 1] if option in call and call.index(option) + 1 < len(call) else None


def build_of(calls, name):
    """The `build` call of the image ``name`` (by its -t reference), or None."""
    return next((call for call in calls if call and call[0] == "build"
                 and any(argument.startswith("g9s-devbox-vpn-%s:" % name) for argument in call)), None)


def runs_of(calls, name):
    """The `run` calls on the image ``name``."""
    return [call for call in calls if call and call[0] == "run"
            and any(argument.startswith("g9s-devbox-vpn-%s:" % name) for argument in call)]


def program_call(runs, marker):
    """The first `run` call whose `-c` program contains ``marker``; the
    program is the argument after `-c`."""
    for call in runs:
        if "-c" in call and marker in call[call.index("-c") + 1]:
            return call
    return None


def script_mutant_breaks(old, new, args, env_extra=None, docker="sudo -n docker", reaches=None):
    """Behavioural mutation of the build script: a broken copy (``old`` →
    ``new``) runs in its own tree through the doubles; True when it does not
    reach what the unbroken script reaches (a green run, or — with
    ``reaches`` — whatever that predicate reads from the process and the
    calls)."""
    base, box = sandbox_dir("mutant")
    if base is None:
        raise RuntimeError("sandbox tools missing: %s" % box)
    try:
        script = script_tree(base, mutated(read(BUILD_SCRIPT), old, new))
        proc, calls = sandbox_run(box, args, docker, env_extra, script=script)
        if reaches is None:
            return not (proc.returncode == 0 and "vpn-build-images: OK: " in proc.stdout)
        return not reaches(proc, calls)
    finally:
        shutil.rmtree(base, ignore_errors=True)


# A double of python3 for the exit-code fork of the suite step of the
# workflow: `-m venv DIR` creates DIR/bin/python as a copy of this double;
# `-m pip install` succeeds; the suite prints FAKE_SUMMARY and FAKE_GATE (the
# two lines the step reads, if any) and exits with FAKE_RC. A call of
# anything else by the copy outside a venv (the system interpreter running
# the suite) leaves a line in FAKE_SYSTEM_LOG.
FAKE_PYTHON = r'''#!/bin/sh
case "$1 $2" in
    "-m venv")
        mkdir -p "$3/bin" && cp "$0" "$3/bin/python" && chmod 0755 "$3/bin/python"
        exit $?
        ;;
    "-m pip") exit 0 ;;
esac
case "$0" in
    */bin/python) ;;
    *) echo "the system interpreter ran the suite" >> "${FAKE_SYSTEM_LOG:-/dev/null}" ;;
esac
if [ -n "${FAKE_SUMMARY:-}" ]; then printf '%s\n' "$FAKE_SUMMARY"; fi
if [ -n "${FAKE_GATE:-}" ]; then printf '%s\n' "$FAKE_GATE"; fi
exit "${FAKE_RC:-0}"
'''

GATE_LINE = "P3V allowlist: file=tests/p3v/not-proven-allowlist.txt entries=14 unexpected=0 not_observed=0"


def run_suite_step(step_text, rc, summary, gate=GATE_LINE):
    """(step exit code, the job summary, the output, whether the system
    interpreter ran the suite) of the suite step executed the way a runner
    does (bash -eo pipefail) with the double of python3 first on PATH."""
    work = temp_dir()
    try:
        bindir = os.path.join(work, "bin")
        os.mkdir(bindir)
        fake = os.path.join(bindir, "python3")
        write_text(fake, FAKE_PYTHON)
        os.chmod(fake, 0o755)
        summary_path = os.path.join(work, "summary.md")
        write_text(summary_path, "")
        system_log = os.path.join(work, "system-python.log")
        write_text(system_log, "")
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                   RUNNER_TEMP=work, GITHUB_STEP_SUMMARY=summary_path,
                   FAKE_RC=str(rc), FAKE_SUMMARY=summary, FAKE_GATE=gate, FAKE_SYSTEM_LOG=system_log)
        proc = run([shutil.which("bash") or "/bin/bash", "-eo", "pipefail", "-c", step_text],
                   cwd=work, env=env, timeout=60)
        # The venv the step names under $RUNNER_TEMP (None when it names none).
        named = re.search(r'^\s*venv="\$RUNNER_TEMP/([\w.-]+)"', step_text, re.M)
        venv_python = os.path.join(work, named.group(1), "bin", "python") if named else None
        created = os.path.isfile(venv_python) if venv_python else False
        return proc.returncode, read(summary_path), proc.stdout + proc.stderr, \
            bool(read(system_log).strip()), created
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# FR-10: the allowlist option of the suite runner (tests/test_p3v.py), on a
# synthetic set of modules of a temporary tree.
# ---------------------------------------------------------------------------

RUNNER_PATH = os.path.join(REPO_ROOT, "tests", "test_p3v.py")

FAKE_MODULE = '''#!/usr/bin/env python3
import sys
NAME = %(name)r
NOT = %(not)r
for probe in NOT:
    print("NOT PROVEN %%s: runs only on the stand (%%s)" %% (probe, NAME))
print("PASS ok-probe")
print("SUMMARY %%s pass=1 fail=0 notproven=%%d" %% (NAME, len(NOT)))
sys.exit(3 if NOT else 0)
'''
# A module whose completion marker is inconsistent: no NOT PROVEN line, but
# two SUMMARY lines (the runner calls it UNPROVEN — nothing named to list).
FAKE_MODULE_UNPROVEN = '''#!/usr/bin/env python3
print("PASS ok-probe")
print("SUMMARY broken pass=1 fail=0 notproven=0")
print("SUMMARY broken pass=1 fail=0 notproven=0")
'''
FAKE_MODULE_FAIL = '''#!/usr/bin/env python3
print("FAIL bad-probe: a failed probe")
print("SUMMARY f_fail pass=0 fail=1 notproven=0")
sys.exit(1)
'''


def synthetic_modules():
    return {
        "one": FAKE_MODULE % {"name": "one", "not": ["probe-a", "probe-b"]},
        "green": FAKE_MODULE % {"name": "green", "not": []},
    }


def load_runner(path):
    spec = importlib.util.spec_from_file_location("p3v_runner_for_f", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_runner(modules, args, runner_path=RUNNER_PATH, files=None):
    """(exit code, output) of the suite runner — the real file by path, or a
    mutated copy — on a synthetic set of modules of a temporary tree; the
    runner's module directory and working root are redirected there. ``files``
    maps a path relative to that root (e.g. the allowlist) to its text."""
    work = temp_dir()
    try:
        moddir = os.path.join(work, "p3v")
        os.mkdir(moddir)
        for stem, text in modules.items():
            write_text(os.path.join(moddir, "test_%s.py" % stem), text)
        for relative, text in (files or {}).items():
            write_text(os.path.join(work, relative), text)
        runner = load_runner(runner_path)
        runner.MODULE_DIR = moddir
        runner.REPO_ROOT = work
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            rc = runner.main([arg.replace("@root@", work) for arg in args])
        return rc, buffer.getvalue()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def allowlist_problem(text, known_modules=None):
    """None when the allowlist file is well-formed: every entry is
    ``<module>:<probe>`` with a non-empty comment on its line (where the probe
    does not run and where it is proven), the entries sorted and unique and
    (with ``known_modules``) naming a module of the suite; else the problem."""
    entries = []
    for number, raw in enumerate(text.splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            if raw.strip() and not raw.lstrip().startswith("#"):
                return "line %d is neither an entry nor a comment" % number
            continue
        module, separator, probe = entry.partition(":")
        if not separator or not module.strip() or not probe.strip():
            return "line %d is not '<module>:<probe>': %r" % (number, raw)
        comment = raw.split("#", 1)[1].strip() if "#" in raw else ""
        if not comment:
            return "entry %r (line %d) has no comment: where it is not run and where it is proven" % (entry, number)
        if known_modules is not None and module.strip() not in known_modules:
            return "entry %r (line %d) names a module that is not in the suite" % (entry, number)
        entries.append(entry)
    if entries != sorted(entries):
        return "the entries are not sorted"
    if len(entries) != len(set(entries)):
        return "the entries have duplicates"
    return None


def allowlist_entries(text):
    return [line.split("#", 1)[0].strip() for line in text.splitlines() if line.split("#", 1)[0].strip()]


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def brief(problems, limit=400):
    return "; ".join(problems)[:limit]


def mutated_nth(text, old, new, occurrence):
    """A broken copy with the ``occurrence``-th (1-based) ``old`` replaced."""
    parts = text.split(old)
    if len(parts) <= occurrence:
        raise ValueError("mutation target #%d not found: %r" % (occurrence, old))
    return old.join(parts[:occurrence]) + new + old.join(parts[occurrence:])


def main():
    h = Harness(MODULE)
    texts = {name: read(os.path.join(REPO_ROOT, path)) for name, path in DOCKERFILES.items()}
    base_text = texts["base"]
    script = read(BUILD_SCRIPT)
    dockerignore = read(DOCKERIGNORE)
    workflow_text = read(WORKFLOW)
    requirements = read(REQUIREMENTS)
    # Stage A-2: the seventh image and the files the smoke of the script reads.
    seven_texts = dict(texts, devbox=read(os.path.join(REPO_ROOT, DEVBOX_DOCKERFILE)))
    copy_sources_of_seven = [(name, source) for name, text in sorted(seven_texts.items())
                             for source, _destination in copy_pairs(text)]
    keeper_text = read(os.path.join(REPO_ROOT, KEEPER))
    port_texts = dict((path, read(os.path.join(REPO_ROOT, path))) for path, _name in CONTROL_PORT_FILES)

    # ---- 1. TEXTUAL PINS ---------------------------------------------------

    problems = base_problems(base_text)
    h.check("TEXTUAL-PIN base Dockerfile: index digests, six apk pins, COPY sources, tini symlink, PYTHONPATH, no ENTRYPOINT",
            not problems, brief(problems))
    for name in CHILDREN:
        problems = children_problem(name, texts[name])
        h.check("TEXTUAL-PIN %s Dockerfile: exact apk pins, COPY sources exist, FROM ${BASE_IMAGE}, no latest, no privileged"
                % name, not problems, brief(problems))
    problems = [problem for problem in (latest_problem(text, label) for label, text in
                                        list(texts.items()) + [("build script", script), ("workflow", workflow_text)])
                if problem]
    h.check("TEXTUAL-PIN no moving tag latest in the six Dockerfiles, the build script and the workflow",
            not problems, brief(problems))
    h.check("TEXTUAL-PIN no privileged in the workflow and the build script",
            not re.search(r"(?i)\bprivileged\b", without_comments(workflow_text))
            and not re.search(r"(?i)\bprivileged\b", without_comments(script)), "the word privileged is outside a comment")
    problems = script_problems(script)
    h.check("TEXTUAL-PIN build script: order, mihomo pin, T14 config tests, route-init usage (keep), named refusal, "
            "installed pins, platform option in run_in, smoke-only mode, DOCKER a command line through one array, "
            "import probes behind the watchdog",
            not problems, brief(problems))
    h.check("TEXTUAL-PIN the golden configurations of the smoke exist in the checkout",
            all(os.path.isfile(os.path.join(FIXTURES, golden)) for golden in (GOLDEN_ROUTER, GOLDEN_FRONT)),
            "%s / %s under tests/fixtures/p3v" % (GOLDEN_ROUTER, GOLDEN_FRONT))
    problem = keeper_usage_problem(script, keeper_text)
    h.check("TEXTUAL-PIN the usage regex of the keeper's smoke is the USAGE line of route_init.py (the command keep included)",
            problem is None, problem or "")
    problem = control_port_problem(port_texts)
    h.check("TEXTUAL-PIN control port: declared exactly once in each of vpnlib manifest, router control process, "
            "sidecar supervisor and devbox client, and all four are the one constant %d" % CONTROL_PORT,
            problem is None, problem or "")
    problems = dockerignore_problems(dockerignore, copy_sources_of_seven)
    h.check("TEXTUAL-PIN .dockerignore: excludes .env, secrets/, tests/, docs/, deploy/, re-includes exactly the manifest "
            "schema, and excludes no COPY source of the seven images (the VPN client of the devbox image included)",
            not problems, brief(problems))
    problem = requirements_problem(requirements)
    h.check("TEXTUAL-PIN deploy/vpn/requirements.txt pins equal the py3-yaml and py3-jsonschema pins of the base image",
            problem is None, problem or "")

    yaml = import_yaml()
    if yaml is None:
        h.not_proven("workflow-yaml", "PyYAML is needed to read the workflow (run the suite with the isolated environment)")
        h.not_proven("workflow-suite-gate", "PyYAML is needed to read the workflow")
        h.not_proven("workflow-step-order-and-triggers", "PyYAML is needed to read the workflow")
    else:
        data = yaml.safe_load(workflow_text)
        problems = workflow_problems(data)
        h.check("TEXTUAL-PIN workflow: decision steps identical to the devbox job, same publish conditions, six images "
                "in order (base first, children FROM its tag), nothing pushed by a build, smoke of the script before "
                "the first push, both tags pushed, digest report",
                not problems, brief(problems))
        problem = suite_problem(data)
        h.check("workflow-suite-gate: the P3V suite gates both jobs before the first build, dependencies first, "
                "exit 0 and 3 green, the summary line in the job summary, one and the same step in both jobs",
                problem is None, problem or "")
        problem = order_problem(data)
        h.check("workflow-step-order-and-triggers: the devbox job gained exactly two steps (the suite before the "
                "builder, the client smoke after the image smoke) and kept its five gated publish steps; "
                "vpn-images keeps its step order",
                problem is None, problem or "")
        problem = triggers_problem(data)
        h.check("workflow-triggers-unchanged: a push of tags v* and the manual dispatch with its two inputs",
                problem is None, problem or "")
        problem = client_smoke_problem(data)
        h.check("workflow-client-smoke: the devbox job smoke-tests the VPN control client of the built image — one "
                "ungated step after the image smoke and before the publish steps, on the image of this run, in a "
                "throwaway container: in place, root:root 0755, compiles, 'VPN is not enabled' with exit 5",
                problem is None, problem or "")

    # ---- 2. MUTATION SELF-TESTS --------------------------------------------

    alpine = "@" + ALPINE_INDEX_DIGEST
    mihomo = "@" + MIHOMO_INDEX_DIGEST
    h.mutation("base-alpine-digest-dropped", lambda: bool(base_problems(mutated(base_text, alpine, ""))))
    h.mutation("base-alpine-digest-altered",
               lambda: bool(base_problems(mutated(base_text, ALPINE_INDEX_DIGEST, "sha256:" + "0" * 64))))
    h.mutation("base-mihomo-digest-dropped", lambda: bool(base_problems(mutated(base_text, mihomo, ""))))
    h.mutation("base-mihomo-version-altered",
               lambda: bool(base_problems(mutated(base_text, "mihomo:v1.19.34@", "mihomo:v1.19.35@"))))
    h.mutation("base-apk-pin-dropped", lambda: bool(base_problems(mutated(base_text, "python3=3.12.16-r0", "python3"))))
    h.mutation("base-apk-pin-altered", lambda: bool(base_problems(mutated(base_text, "py3-yaml=6.0.2-r0", "py3-yaml=6.0.3-r0"))))
    h.mutation("base-package-without-pin",
               lambda: bool(base_problems(mutated(base_text, "tini=0.19.0-r3", "tini=0.19.0-r3 \\\n        bash"))))
    h.mutation("base-copy-source-missing",
               lambda: bool(base_problems(mutated(base_text, "COPY image/vpn/vpnlib ", "COPY image/vpn/vpnlibx "))))
    h.mutation("base-schema-copy-missing",
               lambda: bool(base_problems(mutated(base_text, "COPY " + SCHEMA_SRC + " ", "COPY deploy/vpn/other.json "))))
    h.mutation("base-tini-symlink-dropped",
               lambda: bool(base_problems(mutated(base_text, " && ln -s /sbin/tini /usr/bin/tini", ""))))
    h.mutation("base-pythonpath-changed",
               lambda: bool(base_problems(mutated(base_text, "ENV PYTHONPATH=/usr/local/lib/g9svpn", "ENV PYTHONPATH=/opt"))))
    h.mutation("base-gets-entrypoint",
               lambda: bool(base_problems(base_text + '\nENTRYPOINT ["/usr/bin/tini", "-g"]\n')))
    h.mutation("base-latest-tag", lambda: latest_problem(mutated(base_text, "FROM " + ALPINE_IMAGE + alpine,
                                                                  "FROM " + ALPINE_IMAGE + ":latest AS probe\nFROM " + ALPINE_IMAGE + alpine),
                                                          "base") is not None)
    h.mutation("base-privileged-word",
               lambda: bool(dockerfile_problems("base", base_text + "\nENV PRIVILEGED=1\n")))
    openvpn = texts["openvpn"]
    h.mutation("openvpn-pin-dropped", lambda: bool(children_problem("openvpn", mutated(openvpn, "openvpn=2.6.23-r1", "openvpn"))))
    cpyvpn = texts["cpyvpn"]
    h.mutation("cpyvpn-build-dep-pin-dropped", lambda: bool(children_problem("cpyvpn", mutated(cpyvpn, "git=2.49.1-r0", "git"))))
    router = texts["router"]
    h.mutation("router-from-not-the-base", lambda: bool(children_problem("router", mutated(router, "FROM ${BASE_IMAGE}", "FROM " + ALPINE_IMAGE))))
    h.mutation("router-base-default-changed",
               lambda: bool(children_problem("router", mutated(router, "ARG BASE_IMAGE=" + LOCAL_BASE_TAG, "ARG BASE_IMAGE=g9s-devbox-vpn-base:latest"))))
    h.mutation("dockerignore-reopen-dropped",
               lambda: bool(dockerignore_problems(mutated(dockerignore, "!" + SCHEMA_SRC + "\n", ""))))
    h.mutation("dockerignore-reopen-widened",
               lambda: bool(dockerignore_problems(mutated(dockerignore, "!" + SCHEMA_SRC + "\n",
                                                          "!" + SCHEMA_SRC + "\n!deploy/vpn/bundle.py\n"))))
    h.mutation("dockerignore-tests-reopened",
               lambda: bool(dockerignore_problems(mutated(dockerignore, "tests/\n", ""))))
    h.mutation("requirements-pin-drifts-from-base",
               lambda: requirements_problem(mutated(requirements, "pyyaml==6.0.2", "pyyaml==6.0.3")) is not None)
    h.mutation("script-mihomo-pin-altered",
               lambda: bool(script_problems(mutated(script, r"MIHOMO_VERSION_RE='v1\.19\.34'", r"MIHOMO_VERSION_RE='v1\.19\.3'"))))
    h.mutation("script-front-config-test-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" mihomo-config-test-front expect_output',
                                                    'probe "$name" front-config-removed expect_output'))))
    h.mutation("script-run-loses-platform",
               lambda: bool(script_problems(mutated(script, '"${DOCKER_CMD[@]}" run --rm ${PLATFORM_OPTS[@]+"${PLATFORM_OPTS[@]}"}',
                                                    '"${DOCKER_CMD[@]}" run --rm'))))
    h.mutation("script-refusal-loses-its-name",
               lambda: bool(script_problems(mutated(script, 'echo "$PROG: FATAL: $*" >&2', 'echo "$PROG: $*" >&2'))))
    h.mutation("script-dockerfile-path-relative",
               lambda: bool(script_problems(mutated(script, '-f "$REPO_ROOT/$dockerfile" -t', '-f "$dockerfile" -t'))))
    h.mutation("script-production-sidecar-check-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" no-dummy-files expect_output',
                                                    'probe "$name" no-dummy-check-removed expect_output'))))
    h.mutation("script-production-check-forgets-dockerfiles",
               lambda: bool(script_problems(mutated(script, '"$sidecar/adapters/dummy.py" "$sidecar/dummy" "$sidecar"/Dockerfile.*',
                                                    '"$sidecar/adapters/dummy.py" "$sidecar/dummy"'))))
    h.mutation("script-openvpn-loses-the-production-check",
               lambda: bool(script_problems(mutated(script, 'smoke_production_sidecar "$name"\n    probe "$name" openvpn-version',
                                                    'smoke_sidecar "$name"\n    probe "$name" openvpn-version'))))
    h.mutation("script-cpyvpn-loses-the-production-check",
               lambda: bool(script_problems(mutated(script, 'smoke_production_sidecar "$name"\n    probe "$name" cpyvpn-import',
                                                    'smoke_sidecar "$name"\n    probe "$name" cpyvpn-import'))))
    h.mutation("script-dummy-driver-check-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" dummy-driver-in-place expect_output',
                                                    'probe "$name" dummy-driver-check-removed expect_output'))))
    h.mutation("script-dummy-ctl-reachable-by-name-check-dropped (the stand: g9s-dummy-ctl not found in $PATH)",
               lambda: bool(script_problems(mutated(script,
                                                    '"$(readlink -f "$(command -v g9s-dummy-ctl)")" = /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl',
                                                    '"$(readlink -f /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl)" = /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl'))))
    # Stage A-2: DOCKER as a command line, the smoke of the new files, the
    # keeper's usage, the control port, .dockerignore.
    h.mutation("script-docker-not-split-into-words",
               lambda: bool(script_problems(mutated(script, 'read -r -a DOCKER_CMD <<<"$DOCKER"', 'DOCKER_CMD=("$DOCKER")'))))
    h.mutation("script-docker-call-through-the-unsplit-value",
               lambda: bool(script_problems(mutated(script, '"${DOCKER_CMD[@]}" image inspect --format', '"$DOCKER" image inspect --format'))))
    h.mutation("script-docker-build-through-the-unsplit-value",
               lambda: bool(script_problems(mutated(script, '"${DOCKER_CMD[@]}" build ', '"$DOCKER" build '))))
    h.mutation("script-docker-availability-by-command-v",
               lambda: bool(script_problems(mutated(script, '"${DOCKER_CMD[@]}" info 2>&1 >/dev/null',
                                                    'true; command -v "$DOCKER" >/dev/null 2>&1'))))
    h.mutation("script-router-import-probe-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" router-ctl-imports expect_output',
                                                    'probe "$name" router-ctl-import-removed expect_output'))))
    h.mutation("script-sidecar-import-probe-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" supervisor-imports expect_output',
                                                    'probe "$name" supervisor-import-removed expect_output'))))
    h.mutation("script-import-probe-loses-the-watchdog",
               lambda: bool(script_problems(script.replace('run_in "$name" timeout 20 python3 -I -c',
                                                           'run_in "$name" python3 -I -c'))))
    h.mutation("script-keeper-usage-forgets-keep",
               lambda: bool(script_problems(mutated(script, r"\{keep\|enable\|disable\|status\|readback\}",
                                                    r"\{enable\|disable\|status\|readback\}"))))
    h.mutation("script-keeper-keep-probe-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" keep-refuses-without-router expect_status 1',
                                                    'probe "$name" keep-refusal-removed expect_status 1'))))
    h.mutation("script-keeper-healthcheck-probe-dropped",
               lambda: bool(script_problems(mutated(script, 'probe "$name" healthcheck-refuses-without-state expect_status 1',
                                                    'probe "$name" healthcheck-refusal-removed expect_status 1'))))
    h.mutation("script-keeper-usage-regex-disagrees-with-the-source",
               lambda: keeper_usage_problem(mutated(script, r"\{keep\|enable\|disable\|status\|readback\}",
                                                    r"\{enable\|disable\|status\|readback\}"), keeper_text) is not None)
    h.mutation("keeper-usage-line-changed-under-the-script",
               lambda: keeper_usage_problem(script, mutated(keeper_text,
                                                            "usage: route_init.py {keep|enable|disable|status|readback}",
                                                            "usage: route_init.py {keep|enable|disable|status|readback|purge}")) is not None)
    for path, name in CONTROL_PORT_FILES:
        h.mutation("control-port-altered-in-%s" % os.path.basename(path),
                   lambda path=path, name=name: control_port_problem(
                       dict(port_texts, **{path: mutated(port_texts[path], "%s = %d" % (name, CONTROL_PORT),
                                                         "%s = %d" % (name, CONTROL_PORT + 1))})) is not None)
    h.mutation("control-port-declaration-dropped",
               lambda: control_port_problem(dict(port_texts, **{"image/vpn-client/g9s-vpn":
                                                                port_texts["image/vpn-client/g9s-vpn"].replace("CTL_PORT = 9900\n", "")})) is not None)
    h.mutation("dockerignore-excludes-the-vpn-client",
               lambda: bool(dockerignore_problems(mutated(dockerignore, "scripts/host-prep.sh\n",
                                                           "scripts/host-prep.sh\nimage/vpn-client/\n"), copy_sources_of_seven)))
    h.mutation("dockerignore-excludes-the-router-control-process",
               lambda: bool(dockerignore_problems(mutated(dockerignore, "scripts/host-prep.sh\n",
                                                           "scripts/host-prep.sh\nimage/vpn/router/router_ctl.py\n"),
                                                  copy_sources_of_seven)))
    h.mutation("dockerignore-excludes-the-supervisor-package",
               lambda: bool(dockerignore_problems(dockerignore.replace("**/__pycache__/\n", "**/__pycache__/\nimage/vpn/sidecar/\n"),
                                                  copy_sources_of_seven)))
    if yaml is not None:
        load = lambda text: workflow_problems(yaml.safe_load(text))
        h.mutation("workflow-push-gate-dropped",
                   lambda: bool(load(mutated(workflow_text,
                                             "      - name: Push the smoke-tested images\n        if: steps.meta.outputs.push == 'true'\n        env:\n          VERSION: ${{ steps.meta.outputs.version }}\n          SHA: ${{ steps.meta.outputs.sha }}",
                                             "      - name: Push the smoke-tested images\n        env:\n          VERSION: ${{ steps.meta.outputs.version }}\n          SHA: ${{ steps.meta.outputs.sha }}"))))
        h.mutation("workflow-release-regex-loosened",
                   lambda: bool(load(mutated_nth(workflow_text,
                                                 'if [[ "$version" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+$ ]]; then',
                                                 'if [[ "$version" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+ ]]; then', 2))))
        h.mutation("workflow-smoke-removed",
                   lambda: bool(load(mutated(workflow_text, SMOKE_CALL, "echo smoke removed"))))
        h.mutation("workflow-package-renamed",
                   lambda: bool(load(mutated(workflow_text, "g9s-devbox-vpn-router:", "g9s-devbox-vpn-ruter:"))))
        h.mutation("workflow-build-step-pushes",
                   lambda: bool(load(mutated(workflow_text,
                                             "file: image/vpn/sidecar/Dockerfile.openvpn\n          platforms: linux/amd64\n          push: false",
                                             "file: image/vpn/sidecar/Dockerfile.openvpn\n          platforms: linux/amd64\n          push: true"))))
        h.mutation("workflow-child-without-base-tag",
                   lambda: bool(load(mutated(workflow_text,
                                             "build-args: |\n            BASE_IMAGE=%sbase:%s\n          tags: |\n            %sroute-init:"
                                             % (VPN_PACKAGE, VERSION_REF, VPN_PACKAGE),
                                             "tags: |\n            %sroute-init:" % VPN_PACKAGE))))
        h.mutation("workflow-base-file-swapped",
                   lambda: bool(load(mutated(workflow_text, "file: image/vpn/base/Dockerfile", "file: image/vpn/router/Dockerfile"))))
        h.mutation("workflow-vpn-job-on-the-container-driver (the child images would ask the registry for a base that is not published)",
                   lambda: bool(load(mutated(workflow_text, "          driver: docker\n", "          driver: docker-container\n"))))
        h.mutation("workflow-vpn-job-cache-export (the docker driver has none)",
                   lambda: bool(load(mutated(workflow_text,
                                             "file: image/vpn/router/Dockerfile\n          platforms: linux/amd64\n          push: false",
                                             "file: image/vpn/router/Dockerfile\n          platforms: linux/amd64\n          push: false\n"
                                             "          cache-to: type=gha,mode=max,scope=vpn-router"))))
        suite = lambda text: suite_problem(yaml.safe_load(text))
        suite_line = ('          "$venv/bin/python" tests/test_p3v.py %s %s 2>&1 | tee "$log"'
                      % (ALLOWLIST_OPTION, ALLOWLIST_FILE))
        h.mutation("workflow-suite-missing-in-devbox-job",
                   lambda: suite(mutated(workflow_text, suite_line,
                                         '          "$venv/bin/python" -c "pass" 2>&1 | tee "$log"')) is not None)
        h.mutation("workflow-suite-exit-3-red",
                   lambda: suite(mutated_nth(workflow_text, 'if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then',
                                             'if [ "$rc" -ne 0 ] && [ "$rc" -ne 4 ]; then', 2)) is not None)
        h.mutation("workflow-suite-summary-dropped",
                   lambda: suite(mutated(workflow_text, '          } >> "$GITHUB_STEP_SUMMARY"\n          if [ -z "$line" ] || [ -z "$gate" ]; then',
                                         '          } > /dev/null\n          if [ -z "$line" ] || [ -z "$gate" ]; then')) is not None)
        h.mutation("workflow-suite-dependencies-dropped",
                   lambda: suite(mutated(workflow_text,
                                         '          "$venv/bin/python" -m pip install -r deploy/vpn/requirements.txt\n', "")) is not None)
        h.mutation("workflow-suite-venv-not-created",
                   lambda: suite(mutated(workflow_text, '          python3 -m venv "$venv"\n', "")) is not None)
        h.mutation("workflow-suite-on-system-python",
                   lambda: suite(mutated(workflow_text, suite_line,
                                         '          python3 tests/test_p3v.py %s %s 2>&1 | tee "$log"'
                                         % (ALLOWLIST_OPTION, ALLOWLIST_FILE))) is not None)
        h.mutation("workflow-suite-steps-differ",
                   lambda: suite(mutated_nth(workflow_text, 'echo "P3V test suite: exit $rc;',
                                             'echo "P3V suite: exit $rc;', 2)) is not None)

        # Structural mutations of the parsed workflow (the text is kept, the
        # order or a gate is broken).
        def suite_after_build():
            broken = copy_data(data)
            steps = broken["jobs"]["vpn-images"]["steps"]
            index, step = suite_steps(broken)["vpn-images"]
            del steps[index]
            first_build = next(i for i, other in enumerate(steps)
                               if "build-push-action" in str(other.get("uses") or ""))
            steps.insert(first_build + 1, step)
            return suite_problem(broken) is not None

        def devbox_steps_reordered():
            broken = copy_data(data)
            steps = broken["jobs"]["publish"]["steps"]
            names = [step.get("name") for step in steps]
            first = names.index("Build the image and load it (nothing is pushed yet)")
            second = names.index("Smoke-test the built image")
            steps[first], steps[second] = steps[second], steps[first]
            return order_problem(broken) is not None

        def suite_made_conditional():
            broken = copy_data(data)
            suite_steps(broken)["publish"][1]["if"] = PUBLISH_GATE
            return suite_problem(broken) is not None and order_problem(broken) is not None

        def trigger_widened():
            broken = copy_data(data)
            on = broken[True] if True in broken else broken["on"]
            on["push"]["branches"] = ["main"]
            return triggers_problem(broken) is not None

        h.mutation("workflow-suite-after-build", suite_after_build)
        h.mutation("workflow-devbox-steps-reordered", devbox_steps_reordered)
        h.mutation("workflow-suite-made-conditional", suite_made_conditional)
        h.mutation("workflow-trigger-widened", trigger_widened)
        # FR-10: the allowlist gate of the suite step.
        suite_call = "tests/test_p3v.py %s %s 2>&1" % (ALLOWLIST_OPTION, ALLOWLIST_FILE)
        h.mutation("workflow-suite-allowlist-option-dropped-in-vpn-job",
                   lambda: suite(mutated_nth(workflow_text, suite_call, "tests/test_p3v.py 2>&1", 2)) is not None)
        h.mutation("workflow-suite-allowlist-option-dropped-in-devbox-job",
                   lambda: suite(mutated(workflow_text, suite_call, "tests/test_p3v.py 2>&1")) is not None)
        h.mutation("workflow-suite-gate-requirement-dropped",
                   lambda: suite(mutated(workflow_text, '[ -z "$line" ] || [ -z "$gate" ]', '[ -z "$line" ]')) is not None)
        h.mutation("workflow-suite-allowlist-line-not-in-summary",
                   lambda: suite(mutated(workflow_text, 'echo "- ${gate:-P3V allowlist: NO ALLOWLIST LINE}"\n', "")) is not None)
        # FR-11: the dummy stand image is never pushed.
        h.mutation("workflow-dummy-pushed",
                   lambda: bool(load(mutated(workflow_text,
                                             "for name in base router route-init openvpn cpyvpn; do\n            docker push",
                                             "for name in base router route-init openvpn cpyvpn dummy; do\n            docker push"))))
        h.mutation("workflow-dummy-pushed-by-name",
                   lambda: bool(load(mutated(workflow_text, 'docker push "ghcr.io/governetics/g9s-devbox-vpn-$name:sha-$SHA"',
                                             'docker push "ghcr.io/governetics/g9s-devbox-vpn-$name:sha-$SHA"\n            docker push "ghcr.io/governetics/g9s-devbox-vpn-dummy:$VERSION"'))))
        h.mutation("workflow-report-unmarks-dummy",
                   lambda: bool(load(mutated(workflow_text, " — stand only, not published", ""))))
        h.mutation("workflow-report-digest-loop-covers-dummy",
                   lambda: bool(load(mutated(workflow_text,
                                             "for name in base router route-init openvpn cpyvpn; do\n              image=",
                                             "for name in base router route-init openvpn cpyvpn dummy; do\n              image="))))
        h.mutation("workflow-publishes-four-images",
                   lambda: bool(load(mutated(workflow_text,
                                             "for name in base router route-init openvpn cpyvpn; do\n            docker push",
                                             "for name in base router route-init openvpn; do\n            docker push"))))
        # Stage A-2: the smoke of the VPN control client in the devbox job.
        client = lambda broken: client_smoke_problem(yaml.safe_load(broken))
        step_start = workflow_text.index("      - name: %s\n" % CLIENT_SMOKE_STEP)
        step_end = workflow_text.index("      - name: %s\n" % LOGIN_STEP)
        client_step_text = workflow_text[step_start:step_end]
        h.mutation("workflow-client-smoke-step-removed",
                   lambda: client(workflow_text.replace(client_step_text, "")) is not None
                   and order_problem(yaml.safe_load(workflow_text.replace(client_step_text, ""))) is not None)
        h.mutation("workflow-client-smoke-loses-exit-5",
                   lambda: client(mutated(workflow_text, '[ "$rc" -eq 5 ]', '[ "$rc" -eq 0 ]')) is not None)
        h.mutation("workflow-client-smoke-loses-the-compile",
                   lambda: client(mutated(workflow_text, "python3 -m py_compile /usr/local/bin/g9s-vpn",
                                          "true # compile removed")) is not None)
        h.mutation("workflow-client-smoke-loses-the-mode-check",
                   lambda: client(mutated(workflow_text, '[ "$(stat -c "%u:%g %a" /usr/local/bin/g9s-vpn)" = "0:0 755" ]',
                                          "true")) is not None)
        h.mutation("workflow-client-smoke-loses-the-not-enabled-text",
                   lambda: client(mutated(workflow_text, '*"VPN is not enabled"*', '*"VPN is*"')) is not None)

        def client_smoke_gated():
            broken = copy_data(data)
            steps = broken["jobs"]["publish"]["steps"]
            steps[names_index(steps, CLIENT_SMOKE_STEP)]["if"] = PUBLISH_GATE
            return client_smoke_problem(broken) is not None and order_problem(broken) is not None

        def client_smoke_before_the_build():
            broken = copy_data(data)
            steps = broken["jobs"]["publish"]["steps"]
            index = names_index(steps, CLIENT_SMOKE_STEP)
            step = steps.pop(index)
            steps.insert(names_index(steps, BUILD_STEP), step)
            return client_smoke_problem(broken) is not None and order_problem(broken) is not None

        def client_smoke_of_another_image():
            broken = copy_data(data)
            steps = broken["jobs"]["publish"]["steps"]
            steps[names_index(steps, CLIENT_SMOKE_STEP)]["env"]["REF"] = "${{ env.IMAGE }}:latest"
            return client_smoke_problem(broken) is not None

        h.mutation("workflow-client-smoke-gated", client_smoke_gated)
        h.mutation("workflow-client-smoke-before-the-build", client_smoke_before_the_build)
        h.mutation("workflow-client-smoke-of-another-image", client_smoke_of_another_image)

    # ---- 3. BEHAVIOURAL ----------------------------------------------------

    # FR-10: the allowlist file — its form, and the option of the runner on
    # a synthetic set of modules (the real runner by path).
    if not os.path.isfile(ALLOWLIST_PATH):
        h.fail("allowlist-file-exists", "%s is missing: the gate of the workflow reads it" % ALLOWLIST_FILE)
        allowlist = ""
    else:
        allowlist = read(ALLOWLIST_PATH)
        h.ok("allowlist-file-exists")
    known_modules = sorted(os.path.basename(path)[len("test_"):-len(".py")]
                           for path in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_*.py")))
    problem = allowlist_problem(allowlist, known_modules) if allowlist else "the file is missing or empty"
    h.check("TEXTUAL-PIN allowlist file: every entry <module>:<probe> of a module of the suite, with a comment, "
            "sorted, no duplicates", problem is None, problem or "")
    entries = allowlist_entries(allowlist)
    h.check("TEXTUAL-PIN allowlist file: not empty (probes that run only on the stand or on the node do exist here)",
            bool(entries), "no entries")
    if entries:
        first_entry = entries[0]
        first_line = next(line for line in allowlist.splitlines() if line.split("#", 1)[0].strip() == first_entry)
        h.mutation("allowlist-duplicate-entry",
                   lambda: allowlist_problem(allowlist.replace(first_line, first_line + "\n" + first_line, 1), known_modules) is not None)
        h.mutation("allowlist-entry-without-comment",
                   lambda: allowlist_problem(allowlist.replace(first_line, first_entry, 1), known_modules) is not None)
        h.mutation("allowlist-unsorted",
                   lambda: allowlist_problem(allowlist.replace(first_line, "zz:probe  # out of order\n" + first_line, 1),
                                             None) is not None)
        h.mutation("allowlist-line-not-an-entry",
                   lambda: allowlist_problem(allowlist + "nodoublecolon\n", known_modules) is not None)

        def unknown_module_detected():
            problem = allowlist_problem(allowlist.replace(first_line, first_line + "\nzz:probe  # no such module\n", 1),
                                        known_modules)
            return problem is not None and "not in the suite" in problem

        h.mutation("allowlist-entry-of-unknown-module", unknown_module_detected)
    try:
        synthetic = synthetic_modules()
        rc, out = run_runner(synthetic, [])
        h.check("runner-without-option: NOT PROVEN stays exit 3 and no allowlist line is printed (behaviour unchanged)",
                rc == 3 and "UNEXPECTED" not in out and "NOT OBSERVED" not in out and "P3V allowlist:" not in out
                and "P3V suite: modules=2 passed=1 failed=0 notproven=1" in out,
                "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        option = [ALLOWLIST_OPTION, "@root@/list.txt"]
        rc, out = run_runner(synthetic, option, files={"list.txt": "one:probe-a  # stand only\none:probe-b  # stand only\n"})
        h.check("runner-allowlist-complete: every NOT PROVEN of the run listed is exit 3",
                rc == 3 and "entries=2 unexpected=0 not_observed=0" in out and "UNEXPECTED" not in out
                and "NOT OBSERVED" not in out,
                "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(synthetic, option, files={"list.txt": "one:probe-a  # stand only\n"})
        h.check("runner-allowlist-incomplete: a NOT PROVEN outside the list is exit 1, named",
                rc == 1 and "UNEXPECTED NOT PROVEN: one:probe-b" in out and "unexpected=1" in out,
                "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(synthetic, option, files={"list.txt": "# no entries yet\n"})
        h.check("runner-allowlist-empty: an empty list makes every NOT PROVEN a failure (exit 1)",
                rc == 1 and out.count("UNEXPECTED NOT PROVEN: ") == 2, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(synthetic, option,
                             files={"list.txt": "one:never  # ran here on another platform\none:probe-a  # stand only\none:probe-b  # stand only\n"})
        h.check("runner-allowlist-extra-entry: a listed probe not observed is informational only (exit 3)",
                rc == 3 and "ALLOWLIST NOT OBSERVED: one:never" in out and "not_observed=1" in out
                and "UNEXPECTED" not in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(synthetic, [ALLOWLIST_OPTION, "@root@/absent.txt"])
        h.check("runner-allowlist-missing-file: the gate cannot read its list — exit 2",
                rc == 2 and "not readable" in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(synthetic, option, files={"list.txt": "nodoublecolon\n"})
        h.check("runner-allowlist-malformed: a line that is not <module>:<probe> — exit 2",
                rc == 2 and "is not '<module>:<probe>'" in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        broken = {"broken": FAKE_MODULE_UNPROVEN}
        rc, out = run_runner(broken, [])
        h.check("runner-unproven-module-without-option: a lost completion marker is exit 3, as before",
                rc == 3 and "MODULE broken: UNPROVEN" in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner(broken, option, files={"list.txt": "# no entries yet\n"})
        h.check("runner-unproven-module-with-allowlist: an UNPROVEN module cannot be listed — exit 1",
                rc == 1 and "UNEXPECTED NOT PROVEN: broken:(UNPROVEN module" in out,
                "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        failing = dict(synthetic, f_fail=FAKE_MODULE_FAIL)
        rc, out = run_runner(failing, option,
                             files={"list.txt": "one:probe-a  # stand only\none:probe-b  # stand only\n"})
        h.check("runner-failed-module-with-allowlist: a FAIL is exit 1 whatever the list",
                rc == 1 and "MODULE f_fail: FAIL" in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))
        rc, out = run_runner({"green": FAKE_MODULE % {"name": "green", "not": []}}, option,
                             files={"list.txt": "green:never  # stand only\n"})
        h.check("runner-all-green-with-allowlist: exit 0, the unobserved entry stays informational",
                rc == 0 and "ALLOWLIST NOT OBSERVED: green:never" in out, "rc=%s output=%s" % (rc, " ".join(out.split())[-300:]))

        # Behavioural mutations of the runner: each broken copy must fail the
        # scenario that pins the rule it breaks.
        runner_text = read(RUNNER_PATH)

        def runner_mutant_breaks(old, new, modules, args, files, expected_rc):
            work = temp_dir()
            try:
                target = os.path.join(work, "test_p3v_mutant.py")
                write_text(target, mutated(runner_text, old, new))
                rc, _out = run_runner(modules, args, runner_path=target, files=files)
                return rc != expected_rc
            finally:
                shutil.rmtree(work, ignore_errors=True)

        h.mutation("runner-mutant-passes-an-unexpected-not-proven",
                   lambda: runner_mutant_breaks("    if unexpected:\n        return 1\n", "",
                                                synthetic, option, {"list.txt": "one:probe-a  # stand only\n"}, 1))
        h.mutation("runner-mutant-passes-a-missing-allowlist",
                   lambda: runner_mutant_breaks('            sys.stderr.write("P3V suite: %s\\n" % exc)\n            return 2\n',
                                                '            sys.stderr.write("P3V suite: %s\\n" % exc)\n            return 0\n',
                                                synthetic, [ALLOWLIST_OPTION, "@root@/absent.txt"], {}, 2))
        h.mutation("runner-mutant-passes-an-unproven-module",
                   lambda: runner_mutant_breaks('            if verdict == "UNPROVEN":\n                unproven_modules.append(name)',
                                                '            if False:\n                unproven_modules.append(name)',
                                                broken, option, {"list.txt": "# no entries yet\n"}, 1))
        h.mutation("runner-mutant-fails-a-not-observed-entry",
                   lambda: runner_mutant_breaks("    if failed:\n        return 1\n    if unexpected:\n        return 1\n",
                                                "    if failed:\n        return 1\n    if not_observed:\n        return 1\n    if unexpected:\n        return 1\n",
                                                synthetic, option,
                                                {"list.txt": "one:never  # ran here\none:probe-a  # stand only\none:probe-b  # stand only\n"}, 3))
    except Exception as exc:  # the synthetic harness itself broke: a failure, not a proof gap
        h.fail("runner-synthetic-harness", "raised %r" % (exc,))

    bash = shutil.which("bash")
    if bash is None:
        h.not_proven("behavior-build-script-syntax", "bash is not on this host")
        h.not_proven("behavior-build-script-cli", "bash is not on this host")
        h.not_proven("behavior-smoke-only-base", "bash is not on this host")
        h.not_proven("behavior-refuses-missing-image", "bash is not on this host")
        h.not_proven("behavior-build-context", "bash is not on this host")
        return h.finish()
    proc = run([bash, "-n", BUILD_SCRIPT])
    h.check("behavior-build-script-syntax (bash -n)", proc.returncode == 0, " ".join(proc.stderr.split())[:300])
    proc = script_run(["--help"])
    h.check("behavior-build-script-usage",
            proc.returncode == 0 and all(flag in proc.stdout for flag in ("--tag", "--platform", "--prefix", "--only", "--smoke-only")),
            "rc=%s %s" % (proc.returncode, " ".join((proc.stdout + proc.stderr).split())[:300]))
    proc = script_run(["--only", "nosuchimage"])
    h.check("behavior-refuses-unknown-only",
            proc.returncode == 1 and "vpn-build-images: FATAL: argument: --only knows" in proc.stderr,
            "rc=%s %s" % (proc.returncode, " ".join((proc.stdout + proc.stderr).split())[:300]))
    proc = script_run(["--prefix", "ghcr.io/governetics"])
    h.check("behavior-refuses-prefix-without-slash",
            proc.returncode == 1 and "vpn-build-images: FATAL: argument: --prefix must end with a slash" in proc.stderr,
            "rc=%s %s" % (proc.returncode, " ".join((proc.stdout + proc.stderr).split())[:300]))

    # ---- Stage A-2: DOCKER is a command line, and the smoke lists. The
    # unmodified script runs through the doubles docker and sudo in an
    # explicit sandbox PATH (L-001); no daemon is involved.
    problem = smoke_lists_problem(script, texts)
    h.check("behavior-smoke-lists: the compile list of every image's smoke is exactly the set of Python files its "
            "Dockerfile puts in the image (router_ctl.py, pty_driver.py included)",
            problem is None, problem or "")
    h.mutation("script-router-compile-forgets-router-ctl",
               lambda: smoke_lists_problem(mutated(script, " \\\n            /usr/local/lib/g9svpn/router_ctl.py", ""), texts) is not None)
    h.mutation("script-sidecar-sources-forget-pty-driver",
               lambda: smoke_lists_problem(mutated(script, ' "$sidecar/pty_driver.py"', ""), texts) is not None)
    h.mutation("router-dockerfile-drops-router-ctl-under-the-smoke",
               lambda: smoke_lists_problem(script, dict(texts, router=mutated(texts["router"],
                                                                              "COPY image/vpn/router/router_ctl.py /usr/local/lib/g9svpn/router_ctl.py\n", ""))) is not None)
    h.mutation("sidecar-dockerfile-drops-pty-driver-under-the-smoke",
               lambda: smoke_lists_problem(script, dict(texts, openvpn=mutated(texts["openvpn"],
                                                                              "        /usr/local/lib/g9svpn/sidecar/pty_driver.py \\\n", ""))) is not None)

    base, box = sandbox_dir("cmdline")
    if BASH is None or base is None:
        h.not_proven("behavior-docker-command-line", "/bin/bash or a tool of the sandbox is missing on this host: %s" % (box,))
        h.not_proven("behavior-docker-daemon-refusal", "the sandbox PATH cannot be built on this host")
    else:
        try:
            platform, tag = "linux/amd64", "f-cmd-%d" % os.getpid()
            proc, calls = sandbox_run(box, ["--platform", platform, "--tag", tag], env_extra={"P3V_F_ARCH": platform})
            ok_line = "vpn-build-images: OK: 6 image(s) built, 6 smoke-tested (tag %s, platform %s)" % (tag, platform)
            h.check("behavior-docker-command-line: DOCKER=\"sudo -n docker\" (a node where docker is reachable only as root) "
                    "passes the availability check and the whole run goes through the words of the command line",
                    proc.returncode == 0 and ok_line in proc.stdout and proc.stderr == ""
                    and all(("smoke %s: PASS %s" % (image, probe)) in proc.stdout for image, probe in (
                        ("router", "router-ctl-imports"), ("route-init", "usage-without-command"),
                        ("route-init", "keep-refuses-without-router"), ("route-init", "healthcheck-refuses-without-state"),
                        ("openvpn", "supervisor-imports"), ("cpyvpn", "supervisor-imports"), ("dummy", "supervisor-imports"))),
                    "rc=%s stdout=%s stderr=%s" % (proc.returncode, " ".join(proc.stdout.split())[-300:],
                                                   " ".join(proc.stderr.split())[-300:]))

            order = ["base", "router", "route-init", "openvpn", "cpyvpn", "dummy"]
            build_at = [i for i, call in enumerate(calls) if call[0] == "build"]

            def use_at(name):
                return [i for i, call in enumerate(calls) if call[0] != "build"
                        and any(argument.startswith("g9s-devbox-vpn-%s:" % name) for argument in call)]

            shapes = all(calls[at][:4] == ["build", "--platform", platform, "--progress=plain"]
                         and calls[at][4:6] == ["-f", os.path.join(REPO_ROOT, DOCKERFILES[name])]
                         and calls[at][6:8] == ["-t", "g9s-devbox-vpn-%s:%s" % (name, tag)]
                         and calls[at][8:] == ([] if name == "base" else ["--build-arg", "BASE_IMAGE=g9s-devbox-vpn-base:%s" % tag]) + [REPO_ROOT]
                         for name, at in zip(order, build_at))
            misplaced = [name for k, name in enumerate(order) if len(build_at) == 6 and use_at(name)
                         and build_at[k] > min(use_at(name))]
            h.check("behavior-docker-builds: six builds in the order base first, each from the absolute Dockerfile path "
                    "and the repository root, every child FROM the base tag of this run, --platform on every build",
                    len(build_at) == 6 and shapes and calls[:1] == [["info"]],
                    "builds=%s" % [calls[at] for at in build_at][:2])
            h.check("behavior-docker-order: every image is inspected and run only after its own build; every run is "
                    "--rm with --platform and an --entrypoint",
                    calls[:1] == [["info"]] and len(build_at) == 6 and not misplaced
                    and all(use_at(name) for name in order)
                    and all(call[1:4] == ["--rm", "--platform", platform] and "--entrypoint" in call
                            for call in calls if call[0] == "run"),
                    "uses before builds: %s; images never used: %s" % (misplaced, [name for name in order if not use_at(name)]))

            def run_tail(call):
                """The arguments after the image reference of a run call."""
                at = next((i for i, argument in enumerate(call) if argument.startswith("g9s-devbox-vpn-")), None)
                return call[at + 1:] if at is not None else None

            base_runs = [call for call in calls if call[0] == "run" and run_tail(call) is not None
                         and "g9s-devbox-vpn-base:%s" % tag in call]
            lookup = [call for call in base_runs if run_tail(call) == ["-ec", "command -v tini"]]
            stack = [call for call in base_runs if run_tail(call) is not None and len(run_tail(call)) == 2
                     and run_tail(call)[0] == "-c" and run_tail(call)[1].startswith("import os\n")]
            h.check("behavior-docker-arguments-keep-spaces: `command -v tini` is ONE argument and the multi-line program "
                    "of the vpnlib check is ONE argument (the words of DOCKER are not re-joined with the arguments)",
                    len(lookup) == 1 and len(lookup[0]) == 9 and len(stack) == 1 and len(stack[0]) == 9
                    and 'version("PyYAML")' in run_tail(stack[0])[1] and "print(\"vpnlib\"" in run_tail(stack[0])[1],
                    "lookup=%s stack=%s" % (lookup[:1], [run_tail(call)[:1] for call in stack]))

            def compile_files(name):
                for call in runs_of(calls, name):
                    tail = run_tail(call) or []
                    if len(tail) >= 2 and tail[0] == "-c" and tail[1].startswith("import sys\nfor path in sys.argv[1:]"):
                        return tail[2:]
                return None

            h.check("behavior-docker-smoke-lists: each compile call of the smoke carries exactly the Python files of "
                    "that image's Dockerfile",
                    all(compile_files(name) is not None and sorted(compile_files(name)) == sorted(image_python_files(name, texts[name]))
                        for name in ("router", "route-init", "openvpn", "cpyvpn", "dummy")),
                    {name: compile_files(name) for name in ("router", "route-init", "openvpn", "cpyvpn", "dummy")})

            def watchdog(runs, entry, marker):
                """The run call `--entrypoint timeout IMAGE 20 ENTRY ...` whose
                arguments carry the marker (the watchdog wraps the command)."""
                for call in runs:
                    if "--entrypoint" in call and call[call.index("--entrypoint") + 1] != "timeout":
                        continue
                    tail = run_tail(call) or []
                    if tail[:2] == ["20", entry] and any(marker in argument for argument in tail[2:]):
                        return call
                return None

            h.check("behavior-docker-import-probes-behind-the-watchdog: router_ctl and the supervisor package are "
                    "imported (never started) behind `timeout 20`; the keeper's keep and status behind theirs",
                    watchdog(runs_of(calls, "router"), "python3", "import router_ctl") is not None
                    and all(watchdog(runs_of(calls, name), "python3", "import supervisor, pty_driver") is not None
                            for name in ("openvpn", "cpyvpn", "dummy"))
                    and watchdog(runs_of(calls, "route-init"), "/usr/local/bin/route-init-entrypoint.sh", "keep") is not None
                    and watchdog(runs_of(calls, "route-init"), "/usr/local/bin/route-init-entrypoint.sh", "status") is not None
                    and any("--entrypoint" in call and call[call.index("--entrypoint") + 1] == "/usr/local/bin/route-init-entrypoint.sh"
                            and run_tail(call) == [] for call in runs_of(calls, "route-init")),
                    "router=%s keeper=%s" % (bool(watchdog(runs_of(calls, "router"), "python3", "import router_ctl")),
                                             bool(watchdog(runs_of(calls, "route-init"), "/usr/local/bin/route-init-entrypoint.sh", "keep"))))

            proc, calls = sandbox_run(box, ["--smoke-only"])
            h.check("behavior-docker-default-command-line: without DOCKER the command line is `docker` (the release workflow's mode)",
                    proc.returncode == 0 and "vpn-build-images: OK: 6 image(s) smoke-tested (tag local, platform native of the daemon)" in proc.stdout
                    and proc.stderr == "" and calls and calls[0] == ["info"],
                    "rc=%s stdout=%s stderr=%s" % (proc.returncode, " ".join(proc.stdout.split())[-200:], " ".join(proc.stderr.split())[-200:]))
            proc, calls = sandbox_run(box, ["--tag", tag], env_extra={"P3V_F_INFO_RC": "1"})
            h.check("behavior-docker-daemon-refusal: a daemon that does not answer is the named refusal before anything is built",
                    proc.returncode == 1 and "vpn-build-images: FATAL: docker-unavailable: 'sudo -n docker info' does not answer (exit 1)" in proc.stderr
                    and "OK:" not in proc.stdout and calls == [["info"]],
                    "rc=%s stderr=%s calls=%s" % (proc.returncode, " ".join(proc.stderr.split())[-300:], calls[:2]))
            proc, calls = sandbox_run(box, ["--smoke-only"], docker=None, env_extra={"P3V_F_INFO_RC": "255"})
            h.check("behavior-docker-default-daemon-refusal: the refusal names the command line that was measured (`docker info`)",
                    proc.returncode == 1 and "vpn-build-images: FATAL: docker-unavailable: 'docker info' does not answer (exit 255)" in proc.stderr
                    and calls == [["info"]],
                    "rc=%s stderr=%s" % (proc.returncode, " ".join(proc.stderr.split())[-300:]))
            proc, calls = sandbox_run(box, [], docker="   ")
            h.check("behavior-docker-empty-command-line: a value without words is a named refusal (never an empty exec)",
                    proc.returncode == 1 and "vpn-build-images: FATAL: docker-unavailable: DOCKER names no command" in proc.stderr
                    and calls == [], "rc=%s stderr=%s" % (proc.returncode, " ".join(proc.stderr.split())[-300:]))
            proc, calls = sandbox_run(box, [], docker="nosuchdocker")
            h.check("behavior-docker-command-not-found: a command line that names no executable carries the exit code and the line of the shell",
                    proc.returncode == 1 and "vpn-build-images: FATAL: docker-unavailable: 'nosuchdocker info' does not answer (exit 127): " in proc.stderr
                    and "nosuchdocker: command not found" in proc.stderr and calls == [],
                    "rc=%s stderr=%s" % (proc.returncode, " ".join(proc.stderr.split())[-300:]))

            h.mutation("script-mutant-availability-by-command-v",
                       lambda: script_mutant_breaks('docker_info_detail=$("${DOCKER_CMD[@]}" info 2>&1 >/dev/null) || docker_info_rc=$?',
                                                    'docker_info_detail=$(command -v "$DOCKER" >/dev/null 2>&1) || docker_info_rc=$?',
                                                    ["--platform", platform, "--tag", tag], {"P3V_F_ARCH": platform}))
            h.mutation("script-mutant-build-through-the-unsplit-value",
                       lambda: script_mutant_breaks('"${DOCKER_CMD[@]}" build ', '"$DOCKER" build ',
                                                    ["--platform", platform, "--tag", tag], {"P3V_F_ARCH": platform}))
            h.mutation("script-mutant-run-through-the-unsplit-value",
                       lambda: script_mutant_breaks('"${DOCKER_CMD[@]}" run --rm ', '"$DOCKER" run --rm ',
                                                    ["--platform", platform, "--tag", tag], {"P3V_F_ARCH": platform}))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    docker = docker_daemon(h)
    if docker is None:
        h.not_proven("behavior-smoke-only-base", "no Docker daemon on this host")
        h.not_proven("behavior-refuses-missing-image", "no Docker daemon on this host")
        h.not_proven("behavior-build-context", "no Docker daemon on this host")
    else:
        if run([docker, "image", "inspect", LOCAL_BASE_TAG]).returncode != 0:
            h.not_proven("behavior-smoke-only-base",
                         "the base image %s is not built on this host (scripts/vpn-build-images.sh builds it)" % LOCAL_BASE_TAG)
        else:
            # The mode the release workflow calls: no build, the smoke on an
            # image that is already in the local store.
            proc = script_run(["--smoke-only", "--only", "base"])
            h.check("behavior-smoke-only-base",
                    proc.returncode == 0 and "OK: 1 image(s) smoke-tested" in proc.stdout
                    and proc.stdout.count("smoke base: PASS") >= 8,
                    "rc=%s %s" % (proc.returncode, " ".join((proc.stdout + proc.stderr).split())[-300:]))
        probe_tag = "f-probe-%d" % os.getpid()
        proc = script_run(["--smoke-only", "--only", "base", "--prefix", REGISTRY, "--tag", probe_tag])
        expected = "vpn-build-images: FATAL: image-missing: %sbase:%s is not in the local image store" % (VPN_PACKAGE, probe_tag)
        h.check("behavior-refuses-missing-image (the shape the workflow calls the script with)",
                proc.returncode == 1 and expected in proc.stderr and "PASS" not in proc.stdout,
                "rc=%s %s" % (proc.returncode, " ".join((proc.stdout + proc.stderr).split())[-300:]))
        files = context_listing(h, docker)
        if files is not None:
            leaked = [path for path in files
                      if path.startswith(("tests/", "docs/", "secrets/", ".github/", ".git/"))
                      or os.path.basename(path) in (".env", ".gitignore", "README.md")
                      or os.path.basename(path).startswith(".env.")
                      or "__pycache__" in path or path.endswith((".pyc", ".log", ".swp"))]
            h.check("behavior-build-context: secrets, tests, docs, metadata and caches stay out of the context",
                    not leaked, "in the context: %s" % leaked[:12])
            h.equal("behavior-build-context: deploy/ contributes exactly the manifest schema",
                    sorted(path for path in files if path.startswith("deploy/")), [SCHEMA_SRC])
            # Every COPY source of the seven images, read from the Dockerfiles
            # (a directory source counts when files under it are in the
            # context): the VPN control client of the devbox image included.
            missing = []
            for image, source in copy_sources_of_seven:
                in_context = source in files or any(path.startswith(source.rstrip("/") + "/") for path in files)
                if not in_context:
                    missing.append("%s:%s" % (image, source))
            h.check("behavior-build-context: every COPY source of the seven images is in the context (after .dockerignore)",
                    not missing, "missing: %s" % missing)
            h.check("behavior-build-context: the VPN control client and the new files of stage A-2 are in the context",
                    all(path in files for path in ("image/vpn-client/g9s-vpn", "image/vpn/router/router_ctl.py",
                                                   "image/vpn/sidecar/pty_driver.py")),
                    "absent: %s" % [path for path in ("image/vpn-client/g9s-vpn", "image/vpn/router/router_ctl.py",
                                                      "image/vpn/sidecar/pty_driver.py") if path not in files])

    # The exit-code fork of the suite step, executed the way a runner does
    # (bash -eo pipefail) with a double of python3: the text of the step is
    # the one of the workflow, the behaviour is measured.
    found = suite_steps(yaml.safe_load(workflow_text)) if yaml is not None else {}
    step_text = str(found["publish"][1].get("run") or "") if "publish" in found else ""
    if bash is None or not step_text:
        h.not_proven("behavior-suite-step-exit-fork", "bash or the suite step of the workflow is missing")
    else:
        line = "P3V suite: modules=7 passed=5 failed=0 notproven=2"
        for rc, why in ((0, "green"), (3, "every NOT PROVEN of the run is in the allowlist")):
            step_rc, summary, output, system_ran, venv_created = run_suite_step(step_text, rc, line)
            h.check("behavior-suite-step: suite exit %d continues the job (%s), both lines reach the summary" % (rc, why),
                    step_rc == 0 and line in summary and GATE_LINE in summary and "exit code: `%d`" % rc in summary,
                    "step rc=%s; summary=%r; output=%s" % (step_rc, summary.strip()[:300], " ".join(output.split())[-200:]))
            h.check("behavior-suite-step: suite exit %d: the venv is created and the suite runs on its interpreter, "
                    "not on the system python" % rc,
                    venv_created and not system_ran,
                    "venv interpreter created=%s; system interpreter ran the suite=%s" % (venv_created, system_ran))
        for rc in (1, 2):
            step_rc, summary, output, _system_ran, _venv_created = run_suite_step(step_text, rc, line)
            h.check("behavior-suite-step: suite exit %d fails the step before any build" % rc,
                    step_rc == 1 and ("::error::the P3V test suite exited %d" % rc) in output,
                    "step rc=%s; output=%s" % (step_rc, " ".join(output.split())[-200:]))
        step_rc, summary, output, _system_ran, _venv_created = run_suite_step(step_text, 0, "")
        h.check("behavior-suite-step: a lost summary line fails the step (no optimistic green)",
                step_rc == 1 and "NO SUMMARY LINE" in summary and "::error::" in output,
                "step rc=%s; summary=%r" % (step_rc, summary.strip()[:200]))
        # FR-10: exit 3 without the allowlist line of the runner (a runner that
        # predates the gate, or a lost marker) is not a pass.
        step_rc, summary, output, _system_ran, _venv_created = run_suite_step(step_text, 3, line, gate="")
        h.check("behavior-suite-step: suite exit 3 without the allowlist line fails the step (no pass without the gate)",
                step_rc == 1 and "NO ALLOWLIST LINE" in summary and "::error::" in output,
                "step rc=%s; summary=%r; output=%s" % (step_rc, summary.strip()[:300], " ".join(output.split())[-200:]))
        # Positive control of the double: a step that starts the suite on
        # the system interpreter is reported by it (so "not reported" above
        # is a measurement, not an echo).
        broken = step_text.replace('"$venv/bin/python" tests/test_p3v.py', "python3 tests/test_p3v.py", 1)
        _rc, _summary, _output, system_ran, _created = run_suite_step(broken, 0, line)
        h.check("positive-control: the double reports a suite started by the system interpreter",
                broken != step_text and system_ran, "the double did not report the system interpreter")

    # Not provable from a test process on this host (stated, not skipped).
    h.not_proven("build-amd64",
                 "the build and the smoke under linux/amd64 run on the node; this host built and smoked linux/arm64 "
                 "(evidence/F-build.log of the session)")
    h.not_proven("workflow-run",
                 "the workflow run on the hosting (creation of the five packages, publication on a release tag) is the "
                 "operator's release decision and is never started from a test")
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
