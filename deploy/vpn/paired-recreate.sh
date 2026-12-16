#!/bin/bash
# g9s-devbox paired recreate of devbox and route-init (D-004 (v); B-M9).
#
# ONE command for the paired procedure, used two ways: as the manual runbook
# command from a host shell, and as ExecStart of the systemd unit that
# host-prep --with-vpn installs (deploy/vpn/systemd/g9s-devbox-paired.service)
# so that a node reboot recovers without a human.
#
#   1. docker compose ... up -d --force-recreate devbox route-init
#      Compose starts route-init after devbox (service_started) and itself
#      waits for the healthy router, which devbox depends on.
#   2. wait for the health of devbox (its barrier runs before sshd).
#   3. docker compose ... run --rm --no-deps route-init readback.
#
# Idempotent and safe to repeat: route-init enable is idempotent for the same
# netns (original-default.json is not rewritten), and every step is re-run.
# A repeat DOES recreate devbox again, which interrupts in-flight work (the
# same price as the manual procedure); the unit only runs it at boot.
# Nothing from the env file or the bundle is ever printed.
#
# Usage:
#   paired-recreate.sh --compose-dir DIR --env-file FILE [--compose-file FILE]...
#                     --project NAME [--health-timeout SECONDS]
#   paired-recreate.sh --unit-config FILE     (the same keys, one KEY=value per
#                                              line; written by host-prep)
#
# --compose-file paths are relative to --compose-dir; the default is the one
# file deploy/compose.vpn.yml. Named exit codes:
#   0  OK                 2  USAGE        3  PRECONDITION (docker CLI, files)
#   10 UP_FAILED         20 HEALTH_TIMEOUT
#   21 HEALTH_UNHEALTHY  30 READBACK_FAILED

set -uo pipefail

log() { echo "paired-recreate: $*"; }
err() { echo "paired-recreate: FATAL: $*" >&2; }
usage() { err "usage: $0 --compose-dir <dir> --env-file <file> [--compose-file <file>]... --project <name> [--health-timeout <seconds>] | --unit-config <file>"; exit 2; }
die() { err "$*"; exit 1; }
pre()  { err "precondition: $*"; exit $RC_PRECONDITION; }

RC_OK=0 RC_USAGE=2 RC_PRECONDITION=3
RC_UP_FAILED=10 RC_HEALTH_TIMEOUT=20 RC_HEALTH_UNHEALTHY=21 RC_READBACK_FAILED=30

COMPOSE_DIR= ENV_FILE= COMPOSE_FILES= PROJECT= HEALTH_TIMEOUT=300 UNIT_CONFIG=

while [ $# -gt 0 ]; do
  case "$1" in
    --compose-dir)   [ $# -ge 2 ] || usage; COMPOSE_DIR=$2; shift 2 ;;
    --env-file)      [ $# -ge 2 ] || usage; ENV_FILE=$2; shift 2 ;;
    --compose-file)  [ $# -ge 2 ] || usage; COMPOSE_FILES="$COMPOSE_FILES $2"; shift 2 ;;
    --project)       [ $# -ge 2 ] || usage; PROJECT=$2; shift 2 ;;
    --health-timeout) [ $# -ge 2 ] || usage; HEALTH_TIMEOUT=$2; shift 2 ;;
    --unit-config)   [ $# -ge 2 ] || usage; UNIT_CONFIG=$2; shift 2 ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done

# --unit-config: KEY=value lines (the format host-prep writes), read without
# sourcing: nothing in the file is executed.
if [ -n "$UNIT_CONFIG" ]; then
  [ -z "$COMPOSE_DIR$ENV_FILE$COMPOSE_FILES$PROJECT" ] || usage
  [ -f "$UNIT_CONFIG" ] || pre "unit config '$UNIT_CONFIG' is missing"
  key= value=
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    case "$line" in '#'*) continue ;; esac
    key=${line%%=*}; value=${line#*=}
    [ "$key" != "$line" ] || pre "unit config '$UNIT_CONFIG' has a line without '='"
    case "$key" in
      COMPOSE_DIR) COMPOSE_DIR=$value ;;
      ENV_FILE) ENV_FILE=$value ;;
      COMPOSE_FILES) COMPOSE_FILES=$value ;;
      PROJECT) PROJECT=$value ;;
      HEALTH_TIMEOUT) HEALTH_TIMEOUT=$value ;;
      *) pre "unit config '$UNIT_CONFIG' has an unknown key '$key'" ;;
    esac
  done < "$UNIT_CONFIG"
  UNIT_CONFIG=
fi

[ -n "$COMPOSE_DIR" ] || usage
[ -n "$ENV_FILE" ] || usage
[ -n "$PROJECT" ] || usage
COMPOSE_FILES=${COMPOSE_FILES# }
[ -n "$COMPOSE_FILES" ] || COMPOSE_FILES=deploy/compose.vpn.yml
case "$PROJECT" in
  ''|*[!a-z0-9-]*) pre "--project must match ^[a-z][a-z0-9-]*\$, got '$PROJECT'" ;;
esac
case "$PROJECT" in [a-z]*) ;; *) pre "--project must start with a lowercase letter, got '$PROJECT'" ;; esac
case "$HEALTH_TIMEOUT" in ''|*[!0-9]*) pre "--health-timeout must be numeric (seconds), got '$HEALTH_TIMEOUT'" ;; esac
[ "$HEALTH_TIMEOUT" -ge 1 ] && [ "$HEALTH_TIMEOUT" -le 3600 ] || pre "--health-timeout must be 1..3600 seconds, got '$HEALTH_TIMEOUT'"
for p in "$COMPOSE_DIR" "$ENV_FILE"; do
  case "$p" in /*) ;; *) pre "path '$p' must be absolute" ;; esac
done
[ -d "$COMPOSE_DIR" ] && [ ! -L "$COMPOSE_DIR" ] || pre "--compose-dir '$COMPOSE_DIR' must be an existing real directory"
[ -f "$ENV_FILE" ] && [ ! -L "$ENV_FILE" ] || pre "--env-file '$ENV_FILE' must be an existing regular file (its contents are never printed)"
command -v docker > /dev/null 2>&1 || pre "docker CLI not found; paired recreate drives docker compose"

# The fixed compose argument list of every call below. No --project-directory:
# Compose resolves relative paths of a file against the directory of the first
# -f file, exactly as the manual `docker compose -f deploy/compose.yml` does.
COMPOSE=(docker compose -p "$PROJECT" --env-file "$ENV_FILE")
for f in $COMPOSE_FILES; do
  case "$f" in
    /*) fp=$f ;;
    *) fp=$COMPOSE_DIR/$f ;;
  esac
  [ -f "$fp" ] && [ ! -L "$fp" ] || pre "compose file '$fp' is missing"
  COMPOSE+=(-f "$fp")
done

# --- 0. the manifest set is validated BEFORE anything starts (D-004 (zh)) -----
# The effective set is the bundle the consumers mount: every
# <DEVBOX_HOST_PATH>/services/vpn/manifests/<id>.yaml (one directory, so the
# whole set is present or the bind with create_host_path: false would refuse
# anyway). The library of the compose directory (image/vpn/vpnlib) validates
# it as one set against the transit network of the env file; the two values
# are read from the env file and never echoed. An invalid set, or a check that
# cannot run, is a precondition failure: nothing is started.
env_value() { # <key>: the value of KEY in the env file (never printed by this script)
  local key=$1 line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in "$key="*) printf '%s\n' "${line#"$key="}"; return 0 ;; esac
  done < "$ENV_FILE"
  return 1
}
HOST_PATH=$(env_value DEVBOX_HOST_PATH) || pre "the env file names no DEVBOX_HOST_PATH; the manifest set cannot be located"
TRANSIT=$(env_value VPN_TRANSIT_SUBNET) || pre "the env file names no VPN_TRANSIT_SUBNET; the manifest set cannot be validated against the transit network"
case "$HOST_PATH" in \"*) HOST_PATH=${HOST_PATH#\"}; HOST_PATH=${HOST_PATH%\"} ;; \'*) HOST_PATH=${HOST_PATH#\'}; HOST_PATH=${HOST_PATH%\'} ;; esac
case "$TRANSIT" in \"*) TRANSIT=${TRANSIT#\"}; TRANSIT=${TRANSIT%\"} ;; \'*) TRANSIT=${TRANSIT#\'}; TRANSIT=${TRANSIT%\'} ;; esac
[ -n "$HOST_PATH" ] && [ -n "$TRANSIT" ] || pre "DEVBOX_HOST_PATH or VPN_TRANSIT_SUBNET is empty in the env file"
command -v python3 > /dev/null 2>&1 || pre "python3 not found; the manifest set cannot be validated (the node needs python3 with python3-yaml and python3-jsonschema)"
BUNDLE=$HOST_PATH/services/vpn
[ -d "$BUNDLE/manifests" ] || pre "the manifest directory $BUNDLE/manifests is missing; the set cannot be validated (and the bind mounts would refuse)"
validate_rc=0
python3 -I - "$COMPOSE_DIR/image/vpn" "$BUNDLE" "$TRANSIT" <<'PY' || validate_rc=$?
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
try:
    from vpnlib import manifest
except ImportError as exc:
    sys.stderr.write("validate-set: startup error: %s (python3-yaml and python3-jsonschema are needed on the node)\n" % exc)
    sys.exit(2)
bundle, transit = sys.argv[2], sys.argv[3]
try:
    paths = manifest.profile_paths_in(os.path.join(bundle, "manifests"))
    profiles = manifest.load_and_validate(paths, bundle_root=bundle, transit_subnet=transit)
except manifest.ManifestSetupError as exc:
    sys.stderr.write("validate-set: startup error: %s\n" % exc.message)
    sys.exit(2)
except manifest.ManifestError as exc:
    for record in exc.records:
        sys.stderr.write("validate-set: %s: %s %s\n" % record)
    sys.stderr.write("validate-set: REJECTED %d profile(s), %d violation(s)\n" % (len(paths), len(exc.records)))
    sys.exit(1)
print("validate-set: OK %d profile(s): %s" % (len(profiles), " ".join(p.id for p in profiles)))
PY
[ "$validate_rc" -eq 0 ] || pre "the manifest set under $BUNDLE is not valid or could not be validated (see the lines above); nothing was started"
log "step 0 done: manifest set validated"

log "project $PROJECT: paired recreate of devbox + route-init (compose files: $COMPOSE_FILES)"

# --- 1. up -d --force-recreate devbox route-init ---------------------------------
if ! "${COMPOSE[@]}" up -d --force-recreate devbox route-init; then
  err "step 1 failed: docker compose up --force-recreate devbox route-init; nothing was rolled back, see the compose output above"
  exit $RC_UP_FAILED
fi
log "step 1 done: devbox and route-init recreated"

# --- 2. health of devbox ----------------------------------------------------------
cid=$("${COMPOSE[@]}" ps -q devbox 2>/dev/null) || cid=
if [ -z "$cid" ]; then
  err "step 2 failed: no container id for service devbox (docker compose ps -q devbox)"
  exit $RC_HEALTH_UNHEALTHY
fi
waited=0
health=
while :; do
  health=$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null) || health=
  case "$health" in
    healthy) break ;;
    unhealthy)
      err "step 2 failed: devbox is unhealthy after ${waited}s (the route barrier or sshd refused; docker logs $cid)"
      exit $RC_HEALTH_UNHEALTHY
      ;;
    '')
      err "step 2 failed: cannot read the health of devbox ($cid)"
      exit $RC_HEALTH_UNHEALTHY
      ;;
  esac
  if [ "$waited" -ge "$HEALTH_TIMEOUT" ]; then
    err "step 2 failed: devbox not healthy within ${HEALTH_TIMEOUT}s (last status: $health)"
    exit $RC_HEALTH_TIMEOUT
  fi
  sleep 2
  waited=$((waited + 2))
done
log "step 2 done: devbox healthy after ${waited}s ($cid)"

# --- 3. readback ------------------------------------------------------------------
if ! "${COMPOSE[@]}" run --rm --no-deps route-init readback; then
  err "step 3 failed: route-init readback did not confirm the applied state (exit above); devbox runs, the policy state is NOT proven"
  exit $RC_READBACK_FAILED
fi
log "step 3 done: route-init readback confirmed"
log "RESULT OK"
exit $RC_OK
