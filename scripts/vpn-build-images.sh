#!/bin/bash
# g9s-devbox VPN images: build of the six images and their smoke (phase P3V).
#
# Order: base first, then every image FROM the local base tag:
#   g9s-devbox-vpn-base        image/vpn/base/Dockerfile
#   g9s-devbox-vpn-router      image/vpn/router/Dockerfile
#   g9s-devbox-vpn-route-init  image/vpn/route-init/Dockerfile
#   g9s-devbox-vpn-openvpn     image/vpn/sidecar/Dockerfile.openvpn
#   g9s-devbox-vpn-cpyvpn      image/vpn/sidecar/Dockerfile.cpyvpn
#   g9s-devbox-vpn-dummy       image/vpn/sidecar/Dockerfile.dummy   (stand only:
#                     built and smoke-tested here, never published by the release
#                     workflow; the production sidecar images carry no dummy file)
# Context: the repository root (.dockerignore keeps secrets, tests, docs and
# deploy/ out, except the manifest schema). After EVERY image its smoke runs
# on the built image itself: the interpreter of the image imports the library
# and reads the schema, the pinned tools answer, the image's own entrypoints
# are in place, the Python sources of the image compile, the control process
# of the router and the supervisor package of the sidecars import without
# starting anything, the keeper answers its usage and its named refusals, and
# mihomo tests the golden configurations (the router's and the front's). The
# first failing step stops the run with a named line
# `vpn-build-images: FATAL: <step>: <detail>` and a non-zero exit; nothing
# is reported as built or passed before it is.
#
# The Docker command line is the environment variable DOCKER (default:
# `docker`): its value is split into words and run directly — nothing goes
# through a shell, and a path with a space cannot be a word of it. On a node
# where docker is reachable only as root:
#   DOCKER="sudo -n docker" scripts/vpn-build-images.sh --platform linux/amd64
# Availability is measured by running `info` (the daemon answers), not by a
# lookup of the value on PATH.
#
# usage: vpn-build-images.sh [--tag TAG] [--platform OS/ARCH] [--prefix PREFIX]
#                            [--only NAME] [--smoke-only]
#   --tag TAG         image tag (default: local)
#   --platform OS/ARCH  build and smoke for that platform (default: the
#                     native platform of the Docker daemon)
#   --prefix PREFIX   registry prefix of the image names (default: none);
#                     the release workflow passes ghcr.io/governetics/
#   --only NAME       base plus that one image (NAME: router, route-init,
#                     openvpn, cpyvpn, dummy)
#   --smoke-only      the images are already built under these names (the
#                     release workflow builds with its own build step and
#                     runs this smoke); base is checked with --only base
#
# The smoke is the same for a local build and for the release workflow.
# The build under linux/amd64 on an arm64 host is emulation and is left to
# the node: a smoke that passes under emulation is not a proof for the node.
set -eu -o pipefail

PROG=vpn-build-images
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The Docker command line, split into words (whitespace): `docker`, or e.g.
# `sudo -n docker` on a node where the daemon is reachable only as root. Every
# call of this script goes through the array DOCKER_CMD: the words stay
# separate arguments, and the arguments of a call keep their spaces.
DOCKER=${DOCKER:-docker}
read -r -a DOCKER_CMD <<<"$DOCKER"

TAG=local
PLATFORM=
PREFIX=
ONLY=
SMOKE_ONLY=0

IMAGES="base router route-init openvpn cpyvpn dummy"
# The mihomo version of the base image, as an extended regular expression
# (one space after it: v1.19.34 is not v1.19.340).
MIHOMO_VERSION_RE='v1\.19\.34'
GOLDEN_DIR="$REPO_ROOT/tests/fixtures/p3v"
GOLDEN_ROUTER="b/router-config.golden.yaml"
GOLDEN_FRONT="d/golden/front-dummy.yaml"

# Exact apk pins of the base image (image/vpn/base/Dockerfile), compared with
# what the built image really has installed.
BASE_APK_PINS="iproute2-6.15.0-r0
nftables-1.1.3-r0
py3-jsonschema-4.23.0-r0
py3-yaml-6.0.2-r0
python3-3.12.16-r0
tini-0.19.0-r3"

# Run by the interpreter of the image: the library stack of the base (the
# same versions as deploy/vpn/requirements.txt) and the schema beside it.
VPNLIB_CHECK='import os
from importlib.metadata import version
import vpnlib.manifest as manifest
pyyaml = version("PyYAML")
jsonschema = version("jsonschema")
assert pyyaml == "6.0.2", "PyYAML " + pyyaml
assert jsonschema == "4.23.0", "jsonschema " + jsonschema
path = manifest.schema_path()
manifest.load_schema()
print("vpnlib", pyyaml, jsonschema, os.path.basename(path))'

usage() {
    cat <<EOF
usage: $PROG [--tag TAG] [--platform OS/ARCH] [--prefix PREFIX] [--only NAME] [--smoke-only]
  --tag TAG           image tag (default: local)
  --platform OS/ARCH  build and smoke for that platform (default: the native
                      platform of the Docker daemon)
  --prefix PREFIX     registry prefix of the image names (default: none)
  --only NAME         base plus that one image (router | route-init | openvpn | cpyvpn | dummy)
  --smoke-only        the images are already built under these names; only the
                      smoke runs (base alone: --only base)
environment:
  DOCKER              the Docker command line, split into words (default:
                      docker; on a node where docker is reachable only as
                      root: sudo -n docker); availability is checked by info
EOF
}

die() {
    echo "$PROG: FATAL: $*" >&2
    exit 1
}

note() {
    echo "$PROG: $*"
}

# ---- argument parsing ------------------------------------------------------

while [ $# -gt 0 ]; do
    case "$1" in
        --tag)
            [ $# -ge 2 ] && [ -n "$2" ] || die "argument: --tag needs a value"
            TAG=$2
            shift 2
            ;;
        --platform)
            [ $# -ge 2 ] && [ -n "$2" ] || die "argument: --platform needs a value"
            PLATFORM=$2
            shift 2
            ;;
        --prefix)
            [ $# -ge 2 ] || die "argument: --prefix needs a value"
            PREFIX=$2
            shift 2
            ;;
        --only)
            [ $# -ge 2 ] && [ -n "$2" ] || die "argument: --only needs a value"
            ONLY=$2
            shift 2
            ;;
        --smoke-only)
            SMOKE_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "argument: unknown argument $1"
            ;;
    esac
done

case "$ONLY" in
    "") ;;
    base|router|route-init|openvpn|cpyvpn|dummy) ;;
    *) die "argument: --only knows ${IMAGES// /, }; got '$ONLY'" ;;
esac
if [ -n "$PREFIX" ] && [ "${PREFIX%/}" = "$PREFIX" ]; then
    die "argument: --prefix must end with a slash (got '$PREFIX')"
fi

# ---- names and selection ---------------------------------------------------

dockerfile_of() {
    case "$1" in
        base) echo image/vpn/base/Dockerfile ;;
        router) echo image/vpn/router/Dockerfile ;;
        route-init) echo image/vpn/route-init/Dockerfile ;;
        openvpn) echo image/vpn/sidecar/Dockerfile.openvpn ;;
        cpyvpn) echo image/vpn/sidecar/Dockerfile.cpyvpn ;;
        dummy) echo image/vpn/sidecar/Dockerfile.dummy ;;
        *) die "internal: no Dockerfile is named for image '$1'" ;;
    esac
}

image_ref() {
    echo "$PREFIX"g9s-devbox-vpn-"$1":"$TAG"
}

# selected NAME: the smoke of NAME runs (every image without --only).
selected() {
    [ -z "$ONLY" ] || [ "$ONLY" = "$1" ]
}

# ---- Docker wrappers -------------------------------------------------------

# The platform option goes to build and run alike: a smoke never runs an
# image of another architecture than the one that was asked for. (The
# `${a[@]+"${a[@]}"}` form keeps an empty array legal under `set -u` in
# every bash, including 3.2 of a desktop host.)
PLATFORM_OPTS=()
if [ -n "$PLATFORM" ]; then
    PLATFORM_OPTS=(--platform "$PLATFORM")
fi
EXTRA_RUN_OPTS=()
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vpn-build-images.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# run_in NAME ENTRYPOINT [ARG...]: `docker run --rm` on the built image.
run_in() {
    local name=$1 entry=$2
    shift 2
    "${DOCKER_CMD[@]}" run --rm ${PLATFORM_OPTS[@]+"${PLATFORM_OPTS[@]}"} \
        ${EXTRA_RUN_OPTS[@]+"${EXTRA_RUN_OPTS[@]}"} \
        --entrypoint "$entry" "$(image_ref "$name")" "$@"
}

image_present() {
    local name=$1 arch
    if ! "${DOCKER_CMD[@]}" image inspect "$(image_ref "$name")" >/dev/null 2>&1; then
        die "image-missing: $(image_ref "$name") is not in the local image store (build it first, or pass the right --tag/--prefix)"
    fi
    if [ -n "$PLATFORM" ]; then
        arch=$("${DOCKER_CMD[@]}" image inspect --format '{{.Os}}/{{.Architecture}}' "$(image_ref "$name")")
        [ "$arch" = "$PLATFORM" ] || die "platform-mismatch: $(image_ref "$name") is $arch, expected $PLATFORM"
    fi
}

# ---- build -----------------------------------------------------------------

build_image() {
    local name=$1 dockerfile build_opts
    dockerfile=$(dockerfile_of "$name")
    build_opts=()
    if [ "$name" != base ]; then
        build_opts=(--build-arg "BASE_IMAGE=$(image_ref base)")
    fi
    [ -f "$REPO_ROOT/$dockerfile" ] || die "dockerfile-missing: $dockerfile is not in the repository"
    note "build $name: $dockerfile -> $(image_ref "$name")"
    # The Dockerfile path is absolute: the caller's directory is not the
    # context (the context is the repository root).
    "${DOCKER_CMD[@]}" build ${PLATFORM_OPTS[@]+"${PLATFORM_OPTS[@]}"} --progress=plain \
        -f "$REPO_ROOT/$dockerfile" -t "$(image_ref "$name")" \
        ${build_opts[@]+"${build_opts[@]}"} "$REPO_ROOT" \
        || die "build: $name did not build (the builder output above names the cause)"
}

# ---- smoke framework -------------------------------------------------------
#
# probe IMAGE CHECK VERIFIER [ARG...] runs one named check through its
# verifier (expect_output / expect_exact / expect_status). A failed check
# ends the run right there: a named line on stderr, exit 1.

probe() {
    local name=$1 check=$2 detail rc=0
    shift 2
    if detail=$("$@" 2>&1); then
        note "smoke $name: PASS $check"
    else
        rc=$?
        {
            echo "$PROG: FATAL: smoke: $name/$check failed (exit $rc)"
            printf '%s\n' "$detail" | sed -e 's/^/    | /' | head -20
        } >&2
        exit 1
    fi
}

# The output of the last command of a verifier, for its own detail line.
combined() {
    cat "$WORK/out" "$WORK/err" | tr '\n' ' ' | cut -c1-400
}

# expect_output PATTERN CMD...: exit code 0 and the combined output matches
# the extended regular expression (a version is proven by what the tool
# prints, not by its exit code alone).
expect_output() {
    local pattern=$1 rc=0
    shift
    "$@" > "$WORK/out" 2> "$WORK/err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "exit code $rc; output: $(combined)"
        return 1
    fi
    if ! cat "$WORK/out" "$WORK/err" | grep -Eq -- "$pattern"; then
        echo "the output does not match /$pattern/: $(combined)"
        return 1
    fi
}

# expect_exact EXPECTED CMD...: exit code 0 and stdout sorted is exactly
# EXPECTED sorted.
expect_exact() {
    local expected=$1 rc=0
    shift
    "$@" > "$WORK/out" 2> "$WORK/err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "exit code $rc; output: $(combined)"
        return 1
    fi
    if [ "$(sort "$WORK/out")" != "$(printf '%s\n' "$expected" | sort)" ]; then
        echo "the output differs; expected: $(printf '%s\n' "$expected" | sort | tr '\n' ' ')got: $(sort "$WORK/out" | tr '\n' ' ')"
        return 1
    fi
}

# expect_status CODE PATTERN CMD...: exit code CODE and the combined output
# matches PATTERN (the usage of the keeper that was given no command, a named
# refusal of a command).
expect_status() {
    local code=$1 pattern=$2 rc=0
    shift 2
    "$@" > "$WORK/out" 2> "$WORK/err" || rc=$?
    if [ "$rc" -ne "$code" ]; then
        echo "exit code $rc, expected $code; output: $(combined)"
        return 1
    fi
    if ! cat "$WORK/out" "$WORK/err" | grep -Eq -- "$pattern"; then
        echo "the output does not match /$pattern/: $(combined)"
        return 1
    fi
}

# mihomo_config_test NAME GOLDEN (T14): the mihomo of the image tests a copy
# of a golden configuration (the mounted tree of the checkout stays
# read-only; `mihomo -t` answers "test is successful" or exits non-zero).
mihomo_config_test() {
    local name=$1 golden=$2
    EXTRA_RUN_OPTS=(-v "$GOLDEN_DIR:/golden:ro")
    run_in "$name" sh -ec 'dir=$(mktemp -d); cp "/golden/$1" "$dir/config.yaml"; exec mihomo -t -d "$dir"' sh "$golden"
}

# compile_check NAME FILE...: the sources compile under the interpreter of
# the image (no bytecode file is written).
compile_check() {
    local name=$1
    shift
    run_in "$name" python3 -c 'import sys
for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as handle:
        compile(handle.read(), path, "exec")
print("compiled", len(sys.argv) - 1)' "$@"
}

# ---- smoke of every image --------------------------------------------------

smoke_common() {
    local name=$1
    probe "$name" tini-version expect_output '^tini version 0\.19\.0$' \
        run_in "$name" /usr/bin/tini --version
    probe "$name" tini-in-path expect_output '^/(sbin|usr/bin)/tini$' \
        run_in "$name" sh -ec 'command -v tini'
    probe "$name" vpnlib-stack expect_output '^vpnlib 6\.0\.2 4\.23\.0 manifest-v1\.schema\.json$' \
        run_in "$name" python3 -c "$VPNLIB_CHECK"
    probe "$name" mihomo-version expect_output "^Mihomo Meta $MIHOMO_VERSION_RE " \
        run_in "$name" mihomo -v
}

smoke_base() {
    local name=base
    smoke_common "$name"
    probe "$name" apk-pins expect_exact "$BASE_APK_PINS" \
        run_in "$name" sh -ec 'apk list --installed "$@" 2>/dev/null | cut -d" " -f1' sh \
            python3 py3-yaml py3-jsonschema iproute2 nftables tini
    probe "$name" ip-version expect_output '^ip utility, iproute2-6\.15\.0$' \
        run_in "$name" ip -Version
    probe "$name" nft-version expect_output '^nftables v1\.1\.3 ' \
        run_in "$name" nft --version
    probe "$name" library-and-schema-in-place expect_exact 'manifest-v1.schema.json
vpnlib' run_in "$name" sh -ec 'ls /usr/local/lib/g9svpn/'
}

smoke_router() {
    local name=router
    smoke_common "$name"
    probe "$name" nft-version expect_output '^nftables v1\.1\.3 ' \
        run_in "$name" nft --version
    probe "$name" entrypoints-in-place expect_output '^in place$' \
        run_in "$name" sh -ec 'test -x /usr/local/bin/router-entrypoint.sh && test -x /usr/local/bin/router-healthcheck && echo "in place"'
    probe "$name" sources-compile expect_output '^compiled 3$' \
        compile_check "$name" /usr/local/lib/g9svpn/router_boot.py /usr/local/bin/router-healthcheck \
            /usr/local/lib/g9svpn/router_ctl.py
    # The control process is imported, never started: its module carries no
    # root stage outside main() and opens no listener at import. An import
    # that started the server would hang — the watchdog makes that a failure.
    probe "$name" router-ctl-imports expect_output '^router_ctl imported$' \
        run_in "$name" timeout 20 python3 -I -c 'import sys; sys.path.insert(0, "/usr/local/lib/g9svpn"); import router_ctl; print("router_ctl imported")'
    if [ ! -f "$GOLDEN_DIR/$GOLDEN_ROUTER" ]; then
        die "golden-missing: $GOLDEN_DIR/$GOLDEN_ROUTER is not in the checkout"
    fi
    probe "$name" mihomo-config-test expect_output 'test is successful' \
        mihomo_config_test "$name" "$GOLDEN_ROUTER"
}

smoke_route_init() {
    local name=route-init
    smoke_common "$name"
    probe "$name" entrypoint-in-place expect_output '^in place$' \
        run_in "$name" sh -ec 'test -x /usr/local/bin/route-init-entrypoint.sh && echo "in place"'
    probe "$name" sources-compile expect_output '^compiled 1$' \
        compile_check "$name" /usr/local/lib/g9svpn/route_init.py
    # The keeper decides nothing without a command: its usage, exit 2 (the
    # command list of the usage is the one the image answers to).
    probe "$name" usage-without-command expect_status 2 \
        '^usage: route_init\.py \{keep\|enable\|disable\|status\|readback\}' \
        run_in "$name" /usr/local/bin/route-init-entrypoint.sh
    # `keep` is the service (the compose command of the container). Without
    # the router address it refuses by name before touching anything: exit 1,
    # never the usage (exit 2) and never the keeping loop (the watchdog).
    probe "$name" keep-refuses-without-router expect_status 1 \
        '^route-init: FATAL: router-ip-missing: ' \
        run_in "$name" timeout 20 /usr/local/bin/route-init-entrypoint.sh keep
    # The healthcheck of the service is `status`: without the state bind of
    # the container it answers a named refusal and exit 1 (unhealthy).
    probe "$name" healthcheck-refuses-without-state expect_status 1 \
        '"reason": "state-dir-missing"' \
        run_in "$name" timeout 20 /usr/local/bin/route-init-entrypoint.sh status
}

# sidecar_sources NAME: the Python sources of a sidecar image, in the order of
# its Dockerfile — the common package, the adapter registry, then the adapters
# the image carries (the stand image carries the dummy driver as well).
sidecar_sources() {
    local sidecar=/usr/local/lib/g9svpn/sidecar
    printf '%s\n' "$sidecar/supervisor.py" "$sidecar/hook.py" "$sidecar/cpyvpn_launch.py" \
        "$sidecar/killswitch.py" "$sidecar/linuxnet.py" "$sidecar/pty_driver.py" \
        "$sidecar/vpn-healthcheck" "$sidecar/adapters/__init__.py"
    case "$1" in
        openvpn) printf '%s\n' "$sidecar/adapters/openvpn.py" ;;
        cpyvpn) printf '%s\n' "$sidecar/adapters/cpyvpn.py" ;;
        dummy) printf '%s\n' "$sidecar/adapters/openvpn.py" "$sidecar/adapters/cpyvpn.py" \
            "$sidecar/adapters/dummy.py" "$sidecar/dummy/dummy_driver.py" "$sidecar/dummy/g9s-dummy-ctl" ;;
        *) die "internal: no sidecar sources are named for image '$1'" ;;
    esac
}

# smoke_sidecar NAME: the three sidecar images share the package; the front
# of every one of them is the same mihomo binary (mode direct). The sources
# compiled are exactly the ones the Dockerfile of the image compiles. The
# supervisor package is imported, never started: the import runs no driver
# and opens no listener (a start at import would hang — the watchdog makes it
# a failure).
smoke_sidecar() {
    local name=$1
    local sources=($(sidecar_sources "$name"))
    smoke_common "$name"
    probe "$name" healthcheck-in-place expect_output '^in place$' \
        run_in "$name" sh -ec 'test -x /usr/local/bin/vpn-healthcheck && [ "$(readlink -f /usr/local/bin/vpn-healthcheck)" = /usr/local/lib/g9svpn/sidecar/vpn-healthcheck ] && echo "in place"'
    probe "$name" sources-compile expect_output "^compiled ${#sources[@]}$" \
        compile_check "$name" "${sources[@]}"
    probe "$name" supervisor-imports expect_output '^supervisor pty_driver imported$' \
        run_in "$name" timeout 20 python3 -I -c 'import sys; sys.path.insert(0, "/usr/local/lib/g9svpn/sidecar"); import supervisor, pty_driver; print("supervisor pty_driver imported")'
}

# smoke_production_sidecar NAME: a production sidecar image carries neither
# the dummy driver (a stand image ships in no production image) nor the
# Dockerfiles of the package.
smoke_production_sidecar() {
    local name=$1
    smoke_sidecar "$name"
    probe "$name" no-dummy-files expect_output '^clean$' \
        run_in "$name" sh -ec 'sidecar=/usr/local/lib/g9svpn/sidecar
for path in "$sidecar/adapters/dummy.py" "$sidecar/dummy" "$sidecar"/Dockerfile.*; do
    if [ -e "$path" ]; then echo "present: $path"; exit 1; fi
done
echo clean'
}

smoke_openvpn() {
    local name=openvpn
    smoke_production_sidecar "$name"
    probe "$name" openvpn-version expect_output '^OpenVPN 2\.6\.23 ' \
        run_in "$name" openvpn --version
}

smoke_cpyvpn() {
    local name=cpyvpn
    smoke_production_sidecar "$name"
    probe "$name" cpyvpn-import expect_output '^cpyvpn\.client$' \
        run_in "$name" python3 -c 'import cpyvpn.client; print("cpyvpn.client")'
}

smoke_dummy() {
    local name=dummy
    smoke_sidecar "$name"
    # By name: the stand calls it from the host shell (the library path is not on PATH).
    probe "$name" dummy-ctl-in-place expect_output '^in place$' \
        run_in "$name" sh -ec 'test -x /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl \
    && [ "$(readlink -f "$(command -v g9s-dummy-ctl)")" = /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl ] && echo "in place"'
    probe "$name" dummy-driver-in-place expect_output '^in place$' \
        run_in "$name" sh -ec 'test -f /usr/local/lib/g9svpn/sidecar/adapters/dummy.py && test -f /usr/local/lib/g9svpn/sidecar/dummy/dummy_driver.py && echo "in place"'
    if [ ! -f "$GOLDEN_DIR/$GOLDEN_FRONT" ]; then
        die "golden-missing: $GOLDEN_DIR/$GOLDEN_FRONT is not in the checkout"
    fi
    probe "$name" mihomo-config-test-front expect_output 'test is successful' \
        mihomo_config_test "$name" "$GOLDEN_FRONT"
}

smoke_of() {
    case "$1" in
        base) smoke_base ;;
        router) smoke_router ;;
        route-init) smoke_route_init ;;
        openvpn) smoke_openvpn ;;
        cpyvpn) smoke_cpyvpn ;;
        dummy) smoke_dummy ;;
        *) die "internal: no smoke is named for image '$1'" ;;
    esac
}

# ---- main ------------------------------------------------------------------

# The command line is measured by its daemon, not looked up on PATH: the
# first word of `sudo -n docker` is not docker, and a `command -v` of the
# whole value names no executable — the node build refused exactly there.
# The first line of the failed call's error is part of the refusal (a missing
# password of sudo, an unreachable socket).
[ "${#DOCKER_CMD[@]}" -gt 0 ] || die "docker-unavailable: DOCKER names no command (got '$DOCKER')"
docker_info_rc=0
docker_info_detail=$("${DOCKER_CMD[@]}" info 2>&1 >/dev/null) || docker_info_rc=$?
if [ "$docker_info_rc" -ne 0 ]; then
    docker_info_detail=$(printf '%s' "$docker_info_detail" | head -1 | cut -c1-200)
    die "docker-unavailable: '$DOCKER info' does not answer (exit $docker_info_rc): ${docker_info_detail:-(no error output)}"
fi
[ -f "$REPO_ROOT/.dockerignore" ] || die "context: $REPO_ROOT is not the repository root (no .dockerignore)"

built=0
checked=0
for name in $IMAGES; do
    if [ "$SMOKE_ONLY" -eq 0 ]; then
        # base is always built: every other image starts FROM its local tag.
        if [ "$name" = base ] || selected "$name"; then
            build_image "$name"
            built=$((built + 1))
        fi
    fi
    if selected "$name"; then
        image_present "$name"
        smoke_of "$name"
        checked=$((checked + 1))
    fi
done
if [ "$SMOKE_ONLY" -eq 0 ]; then
    note "OK: $built image(s) built, $checked smoke-tested (tag $TAG, platform ${PLATFORM:-native of the daemon})"
else
    note "OK: $checked image(s) smoke-tested (tag $TAG, platform ${PLATFORM:-native of the daemon})"
fi
