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
"""

import contextlib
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


def dockerignore_problems(text):
    """The exclusions the devbox and VPN builds rely on, and the single
    re-inclusion (the manifest schema) out of deploy/."""
    problems = []
    patterns = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    for required in (".env", ".env.*", "secrets/", "tests/", "docs/", "deploy/"):
        if required not in patterns:
            problems.append(".dockerignore must exclude %r" % required)
    reopens = [line[len("!"):] for line in patterns if line.startswith("!")]
    if reopens != [SCHEMA_SRC]:
        problems.append(".dockerignore re-includes %s; exactly [%s] is allowed" % (reopens, SCHEMA_SRC))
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
    gained exactly one step before the builder) and the gated steps of the
    devbox job are exactly the five publish steps with their one gate."""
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
    ("FR-11: a production sidecar image carries no dummy file", 'probe "$name" no-dummy-files expect_output'),
    ("FR-11: the dummy driver, its directory and the Dockerfiles are what a production image must lack",
     '"$sidecar/adapters/dummy.py" "$sidecar/dummy" "$sidecar"/Dockerfile.*'),
    ("FR-11: the OpenVPN image gets that check",
     'smoke_production_sidecar "$name"\n    probe "$name" openvpn-version'),
    ("FR-11: the cpyvpn image gets that check",
     'smoke_production_sidecar "$name"\n    probe "$name" cpyvpn-import'),
    ("FR-11: the stand image carries the dummy driver", 'probe "$name" dummy-driver-in-place expect_output'),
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
    return problems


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
    h.check("TEXTUAL-PIN build script: order, mihomo pin, T14 config tests, route-init usage, named refusal, "
            "installed pins, platform option in run_in, smoke-only mode",
            not problems, brief(problems))
    h.check("TEXTUAL-PIN the golden configurations of the smoke exist in the checkout",
            all(os.path.isfile(os.path.join(FIXTURES, golden)) for golden in (GOLDEN_ROUTER, GOLDEN_FRONT)),
            "%s / %s under tests/fixtures/p3v" % (GOLDEN_ROUTER, GOLDEN_FRONT))
    problems = dockerignore_problems(dockerignore)
    h.check("TEXTUAL-PIN .dockerignore: excludes .env, secrets/, tests/, docs/, deploy/ and re-includes exactly the manifest schema",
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
        h.check("workflow-step-order-and-triggers: the devbox job gained exactly one step (the suite) and kept its "
                "five gated publish steps; vpn-images keeps its step order",
                problem is None, problem or "")
        problem = triggers_problem(data)
        h.check("workflow-triggers-unchanged: a push of tags v* and the manual dispatch with its two inputs",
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
               lambda: bool(script_problems(mutated(script, '"$DOCKER" run --rm ${PLATFORM_OPTS[@]+"${PLATFORM_OPTS[@]}"}',
                                                    '"$DOCKER" run --rm'))))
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
            needed = ["image/Dockerfile", "image/entrypoint.sh", "image/sshd_config", "image/healthcheck.sh",
                      "scripts/p2-remote-probe.sh", "scripts/p2-git-smoke.sh",
                      "image/vpn/base/Dockerfile", "image/vpn/vpnlib/manifest.py",
                      "image/vpn/router/Dockerfile", "image/vpn/router/nft/10-router-full.nft",
                      "image/vpn/route-init/Dockerfile", "image/vpn/sidecar/Dockerfile.dummy",
                      "image/vpn/sidecar/vpn-healthcheck"]
            missing = [path for path in needed if path not in files]
            h.check("behavior-build-context: every COPY source of the seven images is in the context",
                    not missing, "missing: %s" % missing)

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
