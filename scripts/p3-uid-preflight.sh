#!/bin/bash
# g9s-devbox P3 two-stage UID/GID preflight. Run on the Linux host as root.
#
#   pre-up:     rendered Compose root and exact sibling bind whitelist (plus an
#               optional --host-path cross-check); rendered SFTPGo user; source
#               Samba structure, single /export share, forbidden overrides and
#               auth/force identity; SFTPGo bootstrap structure, counts and
#               host-jq export semantics -- all against the identity marker
#   post-start: rendered and ACTUAL container mounts against the exact
#               whitelist; effective Samba testparm/getent and SFTPGo
#               inspect/id against the marker; required effective Samba values;
#               the effective share composition against the source config;
#               SFTPGo bootstrap load signal from the container log since start
#
# Usage:
#   p3-uid-preflight.sh pre-up|post-start \
#     --compose /path/to/compose.yml --env-file /path/to/.env \
#     [--project NAME] [--host-path /var/lib/devbox]
#
# DOCKER defaults to "docker"; on a root host shell that must sudo Docker, use
# DOCKER="sudo -n docker". --host-path overrides DEVBOX_HOST_PATH from the
# process environment. The env file is passed to Docker Compose but is never
# opened by this script.
#
# Host root: derived from the rendered Compose config (the source of the devbox
# bind mounted at /var/lib/devbox). --host-path / DEVBOX_HOST_PATH is an
# optional cross-check: a value that differs from the rendered root is a FAIL
# ("two different roots"). The identity marker, the Samba source config and the
# SFTPGo bootstrap are read below the RENDERED root, and every sibling bind
# source must lie below it.
#
# Deployment variant: the tool of the LOCAL install (the `standalone`
# variant, deploy/compose.yml), where samba.yml and bootstrap.json are
# bind-mounted from $DEVBOX_HOST_PATH/services/<svc>/config at the ONE
# in-container path /etc/g9s/files (both services; told apart by the service
# name, never by the target). The panel variant (deploy/compose.panel.yml,
# Path A) declares no config binds -- the panel delivers the files itself --
# so this whitelist does not describe it and this script does not apply to
# it: there the invariants are held by the entrypoints of the containers
# (structure, export boundary and identity refusals at start; see the
# compose model).
#
# Numeric ids: uid/gid values from the marker, the rendered Compose file, the
# Samba source config and the runtime readback must be canonical decimals
# (^(0|[1-9][0-9]*)$) and are compared as canonical strings. "01000", "1e3" or
# padded values are a FAIL about the form, never a writer block: the same
# numeric id in another spelling is not a mismatch.
#
# Secret boundary: rendered Compose JSON is captured, never printed. The pinned
# Samba image's own yq reads the bind-mounted source config and the bootstrap
# structure/counts; host jq checks bootstrap export semantics and mount JSON.
# Only auth user, uid, gid, group, global lines, share option lines and the
# single share name are extracted, and lines are matched, never printed: a
# forbidden override is reported by COUNT and parameter NAME. Bootstrap content
# is reduced to three counts plus static violation categories and numeric
# indexes. The SFTPGo container log and docker inspect output are captured,
# never printed. Parser stderr is suppressed in favour of explicit non-secret
# refusal messages.
#
# pre-up returns PASS/FAIL; FAIL stops the documented operator chain before up.
# post-start returns PASS, FAIL, or NOT PROVEN. An actual mismatch (numeric or
# effective identity, required effective Samba value, actual container mount,
# bootstrap not loaded) stops only the mismatched writer through Compose and
# reports exactly which writer was blocked. A form failure and a devbox root
# drift are a FAIL that blocks no writer; devbox is never stopped. An absent/
# non-running container or failed readback is NOT PROVEN, never PASS. A failed
# stop is reported as block NOT PROVEN.
#
# Readback channels are independent. A noncanonical rendered mount set stops
# the writer that runs on it; when that writer's container is absent or cannot
# be identified uniquely the same confirmed deviation is a FAIL that blocks
# nobody and is never reported as a block. Inside one writer a failed readback (unreadable rendered mounts,
# absent effective name, failed getent/id/inspect/logs) is NOT PROVEN for its
# own values only: every other channel of that writer and of the other writer
# is still checked, so a confirmed mismatch is never hidden by it. An unusable
# common root, an untrusted marker or an unreadable rendered Compose model is
# a global refusal: FAIL before any runtime readback, without any stop.
#
# Exit codes: 0 PASS; 1 FAIL/NOT PROVEN/refusal; 2 usage.

set -uo pipefail
# nocasematch makes every case / [[ ]] pattern in this script case-insensitive
# (currently that relaxes the testparm parameter regex in
# extract_testparm_value and the spelling of CLI flags and marker keys).
# Values that must match exactly are compared with the case-sensitive test
# builtin instead, e.g. PHASE and the required effective Samba values.
shopt -s nocasematch

# Messages built by this script go through log/warn/err. Readbacks (paths,
# account names, container user, effective values) may carry anything, so the
# bytes 0x01-0x1F and 0x7F never belong in a message: each one is replaced by a
# visible '?'. That keeps a line from carrying terminal control sequences or a
# forged RESULT line, and never hides the fact that something was replaced. The
# rule is byte-based, hence independent of the operator's locale; text in any
# encoding is kept as is. A message is capped at 2048 bytes: a readback of
# arbitrary length must not turn one message into a slow scan. Output of the
# tools themselves (compose stop, the usage line) is not rewritten.
CONTROL_BYTES=$'\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177'
sanitize() { # <text>
  local text=${1:0:2048} out= i
  if [[ $text != *[$CONTROL_BYTES]* ]]; then
    printf '%s' "$text"
    return 0
  fi
  for ((i = 0; i < ${#text}; i++)); do
    case ${text:i:1} in
      [$CONTROL_BYTES]) out=$out'?' ;;
      *) out=$out${text:i:1} ;;
    esac
  done
  printf '%s' "$out"
}
log()  { echo "p3-uid-preflight: $(sanitize "$*")"; }
warn() { echo "p3-uid-preflight: WARN: $(sanitize "$*")" >&2; }
err()  { echo "p3-uid-preflight: ERROR: $(sanitize "$*")" >&2; }

usage() {
  echo "usage: $0 pre-up|post-start --compose <path> --env-file <path> [--project <name>] [--host-path <absolute-path>]" >&2
  exit 2
}

fail_now() {
  err "$*"
  echo "RESULT: FAIL"
  exit 1
}

# ---------------------------------------------------------------------------
# Failure recorders and canonical-decimal helpers.
# fail_now ends the run where no further check is possible. record_fail keeps
# checking and decides at the end: pre-up -> FAIL; post-start -> FAIL that
# blocks no writer.
# ---------------------------------------------------------------------------
FAIL_WITHOUT_BLOCK=0
record_fail() {
  err "$*"
  FAIL_WITHOUT_BLOCK=1
}

is_canonical_decimal() { # ^(0|[1-9][0-9]*)$; "01000" is NOT canonical
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    0|[1-9]*) return 0 ;;
    *) return 1 ;;
  esac
}

is_digits_only() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; return 0; }

form_message() { # <what> <value> -> "<what> '<value>' is not a canonical decimal; write <canonical form>"
  local what=$1 value=$2 trimmed
  case "$value" in *[![:print:]]*) value='<unprintable>' ;; esac
  trimmed=${value#"${value%%[! ]*}"}
  trimmed=${trimmed%"${trimmed##*[! ]}"}
  if is_digits_only "$trimmed"; then
    trimmed=${trimmed#"${trimmed%%[!0]*}"}
    printf "%s '%s' is not a canonical decimal; write %s" "$what" "$value" "${trimmed:-0}"
  else
    printf "%s '%s' is not a canonical decimal (digits only, no leading zeros, no padding)" "$what" "$value"
  fi
}

printable() { # <text>: the text itself, or a placeholder when it is not printable
  case "$1" in *[![:print:]]*) printf '%s' '<unprintable>' ;; *) printf '%s' "$1" ;; esac
}

ID_VALUE=
checked_id() { # <what> <value>; 0 with ID_VALUE set, else a recorded form failure
  ID_VALUE=$2
  is_canonical_decimal "$2" && return 0
  record_fail "FAIL: $(form_message "$1" "$2")"
  return 1
}

# ---------------------------------------------------------------------------
# CLI and environment.
# ---------------------------------------------------------------------------
[ $# -ge 1 ] || usage
PHASE=$1
shift
# Exact comparison on purpose: under nocasematch a case/[[ ]] pattern would
# accept e.g. "PRE-Up", which the later [ "$PHASE" = pre-up ] test then
# silently routes into the post-start branch.
[ "$PHASE" = pre-up ] || [ "$PHASE" = post-start ] || usage

COMPOSE_FILE= ENV_FILE= PROJECT= HOST_PATH_ARG=
while [ $# -gt 0 ]; do
  case "$1" in
    --compose)   [ $# -ge 2 ] || usage; COMPOSE_FILE=$2; shift 2 ;;
    --env-file)  [ $# -ge 2 ] || usage; ENV_FILE=$2; shift 2 ;;
    --project)   [ $# -ge 2 ] || usage; PROJECT=$2; shift 2 ;;
    --host-path) [ $# -ge 2 ] || usage; HOST_PATH_ARG=$2; shift 2 ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done
[ -n "$COMPOSE_FILE" ] && [ -n "$ENV_FILE" ] || usage
[ -f "$COMPOSE_FILE" ] || fail_now "Compose file is missing or not regular: $COMPOSE_FILE"
[ -f "$ENV_FILE" ] || fail_now "env file is missing or not regular: $ENV_FILE (contents were not read)"
[ "$(id -u)" -eq 0 ] || fail_now "must run as root/sudo"
[ "$(uname -s)" = "Linux" ] || fail_now "Linux with GNU stat is required; refusing on $(uname -s)"
command -v jq > /dev/null 2>&1 || fail_now "jq is required for non-secret JSON field extraction"

DOCKER=${DOCKER:-docker}
read -r -a DOCKER_CMD <<< "$DOCKER"
[ ${#DOCKER_CMD[@]} -gt 0 ] || fail_now "DOCKER resolves to an empty command"
command -v "${DOCKER_CMD[0]}" > /dev/null 2>&1 || fail_now "Docker command not found: ${DOCKER_CMD[0]}"

# Optional cross-check against the rendered root; validated further below.
HOST_PATH=$HOST_PATH_ARG
if [ -z "$HOST_PATH" ]; then HOST_PATH=${DEVBOX_HOST_PATH:-}; fi

# Compose has no --project flag: the project name is passed as -p
# (--project-name), portable across Compose versions. --project stays this
# script's own CLI spelling.
COMPOSE_CMD=("${DOCKER_CMD[@]}" compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE")
if [ -n "$PROJECT" ]; then COMPOSE_CMD+=(-p "$PROJECT"); fi

# ---------------------------------------------------------------------------
# Rendered Compose model: the single source of the host root and of every bind
# the file services are supposed to carry. Captured, never printed.
# ---------------------------------------------------------------------------
RENDERED_JSON=
if ! RENDERED_JSON=$("${COMPOSE_CMD[@]}" config --format json 2>/dev/null); then
  fail_now "docker compose config --format json failed; rendered values were suppressed"
fi

# rendered_bind_source <service> <target>: the bind source the rendered file
# declares for that container path, or nothing (absent/ambiguous/non-string).
rendered_bind_source() { # <service> <target>
  printf '%s\n' "$RENDERED_JSON" | jq -er --arg service "$1" --arg target "$2" '
    [ (.services[$service].volumes // [])[]
      | select((.type == "bind") and ((.target | strings) == $target)) ]
    | if length == 1 then (.[0].source | strings | gsub("//+"; "/") | if . == "/" then . else gsub("/+$"; "") end | select(length > 0))
      else error("rendered-bind-count") end' 2>/dev/null
}

strip_root_slashes() { # <variable-name>: drop trailing slashes, never from "/"
  local current=${!1}
  while [ "$current" != / ] && [ "$current" != "${current%/}" ]; do current=${current%/}; done
  printf -v "$1" '%s' "$current"
}

RENDERED_ROOT=
if ! RENDERED_ROOT=$(printf '%s\n' "$RENDERED_JSON" | jq -er '
    [ (.services.devbox.volumes // [])[]
      | select((.type == "bind") and ((.target | strings) == "/var/lib/devbox")) ]
    | if length == 1 then (.[0].source | strings | gsub("//+"; "/") | select(length > 0))
      else error("rendered-devbox-root-count") end' 2>/dev/null); then
  fail_now "rendered Compose must carry exactly one devbox bind mount with target /var/lib/devbox and a non-empty source"
fi
case "$RENDERED_ROOT" in /*) ;; *) fail_now "rendered devbox bind source is not absolute: $RENDERED_ROOT" ;; esac
[ "$RENDERED_ROOT" != / ] || fail_now "refusing rendered devbox bind source /"
case "$RENDERED_ROOT" in *$'\n'*|*$'\r'*) fail_now "rendered devbox bind source contains a newline/carriage return" ;; esac
strip_root_slashes RENDERED_ROOT

if [ -n "$HOST_PATH" ]; then
  case "$HOST_PATH" in /*) ;; *) fail_now "host path must be absolute: $HOST_PATH" ;; esac
  [ "$HOST_PATH" != / ] || fail_now "refusing host path /"
  case "$HOST_PATH" in *$'\n'*|*$'\r'*) fail_now "host path contains a newline/carriage return" ;; esac
  strip_root_slashes HOST_PATH
  if [ "$HOST_PATH" = "$RENDERED_ROOT" ]; then
    log "rendered host root matches --host-path/DEVBOX_HOST_PATH: $RENDERED_ROOT"
  else
    fail_now "two different roots: --host-path/DEVBOX_HOST_PATH is '$HOST_PATH' but the rendered Compose file binds devbox at '$RENDERED_ROOT'"
  fi
else
  log "rendered host root: $RENDERED_ROOT"
fi

# Source rejection is fatal before up. Post-start attributes known mount
# deviations to each writer and reaches the selective stop path.
if [ "$PHASE" = pre-up ]; then
  OUTSIDE_SERVICES=
  if ! OUTSIDE_SERVICES=$(printf '%s\n' "$RENDERED_JSON" | jq -er --arg root "$RENDERED_ROOT" '
      [ .services | to_entries[]
        | select((.key == "samba") or (.key == "sftpgo"))
        | .key as $service
        | (.value.volumes // [])[]
        | select(.type == "bind")
        | (.source | strings | gsub("//+"; "/")) as $source
        | select(($source != $root) and (($source | startswith($root + "/")) | not))
        | $service ]
      | unique | if length == 0 then "none" else join(", ") end' 2>/dev/null); then
    fail_now "rendered Compose sibling bind sources are unreadable"
  fi
  # jq -er is -e AND -r: string answers arrive raw, without JSON quotes.
  if [ "$OUTSIDE_SERVICES" != none ]; then
    fail_now "rendered Compose binds host paths outside the rendered root '$RENDERED_ROOT' in service(s): $OUTSIDE_SERVICES"
  fi
fi

# The exact persistent mount contract of the file services. The devbox entry
# lets both stages require the model's single bind; post-start also checks the
# actual mount set. devbox remains a tree owner
# (FAIL, never a writer block). Source paths use the same repeated/trailing
# slash normalization as rendered_bind_source. A non-bind entry is kept as a
# mismatching typed record rather than silently filtered out.
expected_mount_set() { # <devbox|samba|sftpgo>
  local service=$1
  case "$service" in devbox|samba|sftpgo) ;; *) return 1 ;; esac
  jq -cSn --arg root "$RENDERED_ROOT" --arg service "$service" '
    if $service == "devbox" then
      [{"type":"bind","source":$root,"target":"/var/lib/devbox","read_only":false}]
    elif $service == "samba" then
      [{"type":"bind","source":($root + "/services/samba/config"),"target":"/etc/g9s/files","read_only":true},
       {"type":"bind","source":($root + "/services/samba/state"),"target":"/data","read_only":false},
       {"type":"bind","source":($root + "/home"),"target":"/export/home","read_only":false},
       {"type":"bind","source":($root + "/workspaces"),"target":"/export/workspaces","read_only":false}]
    else
      [{"type":"bind","source":($root + "/services/sftpgo/config"),"target":"/etc/g9s/files","read_only":true},
       {"type":"bind","source":($root + "/services/sftpgo/state"),"target":"/var/lib/sftpgo","read_only":false},
       {"type":"bind","source":($root + "/home"),"target":"/export/home","read_only":false},
       {"type":"bind","source":($root + "/workspaces"),"target":"/export/workspaces","read_only":false}]
    end | sort_by(.target, .source, .read_only)'
}

canonical_rendered_mounts() { # <service>
  printf '%s\n' "$RENDERED_JSON" | jq -cSer --arg service "$1" '
    def normalized_source: gsub("//+"; "/") | if . == "/" then . else gsub("/+$"; "") end;
    [ (.services[$service].volumes // [])[]
      | if ((.type | type) != "string" or (.target | type) != "string") then error("mount-shape")
        elif .type != "bind" then {"type":.type,"source":null,"target":.target,"read_only":null}
        elif ((.source | type) != "string" or (has("read_only") and ((.read_only | type) != "boolean"))) then error("mount-shape")
        else {"type":"bind","source":(.source | normalized_source),"target":.target,"read_only":(.read_only // false)}
        end ]
    | sort_by(.target, .source, .read_only)' 2>/dev/null
}

check_rendered_mount_set() { # <service>; records a pre-up FAIL, never a writer block
  local service=$1 actual expected
  if ! actual=$(canonical_rendered_mounts "$service"); then
    record_fail "FAIL: rendered Compose $service mounts are unreadable or malformed; the exact bind whitelist could not be evaluated"
    return 0
  fi
  if ! expected=$(expected_mount_set "$service"); then
    record_fail "FAIL: internal exact mount whitelist is unavailable for $service"
    return 0
  fi
  [ "$actual" = "$expected" ] || record_fail "FAIL: rendered Compose $service mount set differs from the exact source/target/read-only bind whitelist; missing, additional, non-bind and read-write drift are forbidden"
  return 0
}

# Never read a noncanonical source during post-start.
SAMBA_CONFIG_SOURCE=$RENDERED_ROOT/services/samba/config
if [ "$PHASE" = pre-up ]; then
  SAMBA_CONFIG_SOURCE=
  if ! SAMBA_CONFIG_SOURCE=$(rendered_bind_source samba /etc/g9s/files); then
    fail_now "rendered Compose samba must carry exactly one bind mount with target /etc/g9s/files"
  fi
  [ "$SAMBA_CONFIG_SOURCE" = "$RENDERED_ROOT/services/samba/config" ] || fail_now "rendered Samba config bind source '$SAMBA_CONFIG_SOURCE' is not '$RENDERED_ROOT/services/samba/config'"
  rendered_bind_source samba /data > /dev/null || fail_now "rendered Compose samba must carry exactly one bind mount with target /data"
  SFTPGO_CONFIG_SOURCE=
  if ! SFTPGO_CONFIG_SOURCE=$(rendered_bind_source sftpgo /etc/g9s/files); then
    fail_now "rendered Compose sftpgo must carry exactly one bind mount with target /etc/g9s/files"
  fi
  rendered_bind_source sftpgo /var/lib/sftpgo > /dev/null || fail_now "rendered Compose sftpgo must carry exactly one bind mount with target /var/lib/sftpgo"
fi

# ---------------------------------------------------------------------------
# Root-owned identity marker, below the rendered root. Only schema/uid/gid are
# accepted content, and uid/gid must be canonical decimals.
# ---------------------------------------------------------------------------
SCHEMA_VERSION=1
MARKER=$RENDERED_ROOT/system/identity
[ ! -L "$MARKER" ] || fail_now "identity marker is a symlink: $MARKER"
[ -f "$MARKER" ] || fail_now "identity marker is missing or not a regular file: $MARKER"
marker_stat=$(stat -c '%u %g %a' "$MARKER" 2>/dev/null) || fail_now "cannot stat identity marker: $MARKER"
[ "$marker_stat" = "0 0 600" ] || fail_now "identity marker actual owner/mode '$marker_stat', expected '0 0 600'"

MARKER_SCHEMA= MARKER_UID= MARKER_GID=
while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || continue
  case "$line" in
    schema=*|uid=*|gid=*) ;;
    *) fail_now "identity marker contains an unknown key/content line" ;;
  esac
  key=${line%%=*}
  value=${line#*=}
  case "$value" in ''|*[!0-9]*) fail_now "identity marker key '$key' has a non-numeric value" ;; esac
  case "$key" in
    schema) [ -z "$MARKER_SCHEMA" ] || fail_now "identity marker has duplicate schema"; MARKER_SCHEMA=$value ;;
    uid)    [ -z "$MARKER_UID" ]    || fail_now "identity marker has duplicate uid"; MARKER_UID=$value ;;
    gid)    [ -z "$MARKER_GID" ]    || fail_now "identity marker has duplicate gid"; MARKER_GID=$value ;;
  esac
done < "$MARKER"
[ -n "$MARKER_SCHEMA" ] && [ -n "$MARKER_UID" ] && [ -n "$MARKER_GID" ] || fail_now "identity marker lacks schema/uid/gid"
[ "$MARKER_SCHEMA" = "$SCHEMA_VERSION" ] || fail_now "identity marker schema $MARKER_SCHEMA != supported $SCHEMA_VERSION"
is_canonical_decimal "$MARKER_UID" || fail_now "identity marker $(form_message uid "$MARKER_UID")"
is_canonical_decimal "$MARKER_GID" || fail_now "identity marker $(form_message gid "$MARKER_GID")"
[ "$MARKER_UID" -ge 1 ] && [ "$MARKER_GID" -ge 1 ] || fail_now "identity marker uid/gid must be >= 1"
EXPECTED_IDENTITY="$MARKER_UID:$MARKER_GID"
log "identity marker verified: schema=$MARKER_SCHEMA uid/gid=$EXPECTED_IDENTITY"

# ---------------------------------------------------------------------------
# pre-up: rendered SFTPGo user and pinned-image readback of both source
# configs.
# ---------------------------------------------------------------------------
valid_account_name() { # Linux names created by the Samba image; no options.
  case "$1" in ''|-*|*[!A-Za-z0-9_.-]*) return 1 ;; *) return 0 ;; esac
}

# forbidden_overrides <counter> <raw-lines-json> <pipe-separated parameter set> <scope>
# The yq counter decides. The host-side jq mirror names the parameters from
# the raw lines with the SAME semantics: case-folded, every whitespace run
# collapsed to one space (gsub; sub would replace the first run only), the
# name taken from the line start up to "=" and kept only if it belongs to the
# set. Samba itself accepts such spellings, so a tab-obfuscated line must not
# slip through either side. A counter that disagrees with the mirrored count
# is a FAIL too. Lines and values are never printed, only counts and names.
forbidden_overrides() {
  local counter=$1 raw_json=$2 name_count names
  case "$counter" in
    ''|*[!0-9]*) record_fail "FAIL: Samba forbidden-override counter for $4 is not a decimal number"; return 0 ;;
  esac
  if ! name_count=$(printf '%s\n' "$raw_json" | jq -er --arg set "$3" '
      [ .[] | select(type == "string")
        | ascii_downcase | gsub("[[:space:]]+"; " ")
        | (try (capture("^ *(?<n>[a-z0-9_:. -]+?) *=").n) catch "") as $n
        | select($set | split("|") | index($n)) ] | length' 2>/dev/null); then
    record_fail "FAIL: Samba $4 lines could not be matched host-side"
    return 0
  fi
  if [ "$name_count" != "$counter" ]; then
    record_fail "FAIL: Samba forbidden-override counter for $4 ($counter) and the host-side name list ($name_count) disagree"
    return 0
  fi
  [ "$counter" -gt 0 ] || return 0
  names=$(printf '%s\n' "$raw_json" | jq -er --arg set "$3" '
      [ .[] | select(type == "string")
        | ascii_downcase | gsub("[[:space:]]+"; " ")
        | (try (capture("^ *(?<n>[a-z0-9_:. -]+?) *=").n) catch "") as $n
        | select($set | split("|") | index($n)) | $n ]
      | unique | join(", ")' 2>/dev/null) || names=unavailable
  record_fail "FAIL: Samba source config declares $counter forbidden override line(s) in $4 (forbidden parameters: $names)"
}

# Opens the rendered Samba source config for the pinned image's yq. The file
# must be a regular non-symlink root:root 0600 file — checked before any
# docker run, which would otherwise create a missing bind source. Every
# invocation exposes only /cfg read-only and executes yq, not Samba. Sets the
# global arrays yq_cmd (JSON answers) and yq_e_cmd (the exit-status form yq -e,
# in which false and any parse error exit non-zero). The image ref itself comes
# from the same rendered Compose JSON as the SFTPGo user.
open_samba_source() {
  local config_file=$SAMBA_CONFIG_SOURCE/samba.yml config_stat
  if [ -L "$config_file" ] || [ ! -f "$config_file" ]; then
    record_fail "FAIL: Samba source config is missing, non-regular, or a symlink: $config_file"
    return 1
  fi
  config_stat=$(stat -c '%u %g %a' "$config_file" 2>/dev/null) || {
    record_fail "FAIL: cannot stat Samba source config: $config_file"
    return 1
  }
  [ "$config_stat" = "0 0 600" ] || {
    record_fail "FAIL: Samba source config actual owner/mode '$config_stat', expected '0 0 600'"
    return 1
  }
  yq_run=("${DOCKER_CMD[@]}" run --rm --entrypoint yq
          -v "$SAMBA_CONFIG_SOURCE:/cfg:ro" "$SAMBA_IMAGE")
  yq_cmd=("${yq_run[@]}" --output-format=json e)
  yq_e_cmd=("${yq_run[@]}" -e)
  return 0
}

# The one share name of the source config, read with the same pinned-image yq
# as the other non-secret fields. ONE has already required a single share
# rooted at /export, so .share[0].name is that share; post-start compares the
# effective share section against it. Needs open_samba_source.
SOURCE_SHARE_NAME=
read_source_share_name() {
  local share_name_json
  SOURCE_SHARE_NAME=
  if ! share_name_json=$("${yq_cmd[@]}" '.share[0].name' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not read the Samba source share name"
    return 1
  fi
  if ! SOURCE_SHARE_NAME=$(printf '%s\n' "$share_name_json" | jq -er 'select(type == "string") | select(length > 0)' 2>/dev/null); then
    record_fail "FAIL: Samba source share name is missing or not a non-empty string"
    return 1
  fi
  return 0
}

pre_up_samba() {
  open_samba_source || return 1
  log "reading non-secret Samba source identity with image $SAMBA_IMAGE"

  # The image's own contract, refused here before any container starts: a
  # structurally usable config, exactly one share rooted at /export (a share
  # with another path would export container internals), and no share option
  # overriding the path.
  local predicate_out predicate_rc=0
  predicate_out=$("${yq_e_cmd[@]}" '(((.auth | type) == "!!seq") and ((.share | type) == "!!seq") and ((.auth | length) > 0) and ((.share | length) > 0) and ([.auth[] | ((type == "!!map") and has("user") and has("group") and has("uid") and has("gid"))] | all) and ([.share[] | ((type == "!!map") and has("name") and has("path"))] | all))' /cfg/samba.yml 2>/dev/null) || predicate_rc=$?
  if [ "$predicate_rc" -ne 0 ]; then
    record_fail "FAIL: Samba source config is structurally invalid: expected an auth list (user/group/uid/gid per entry) and a share list (name/path per entry)"
    return 1
  fi
  predicate_rc=0
  predicate_out=$("${yq_e_cmd[@]}" '((((.share | type) == "!!seq") and ((.share | length) == 1)) and (((.share[0] | type) == "!!map") and ((.share[0].path) == "/export")))' /cfg/samba.yml 2>/dev/null) || predicate_rc=$?
  [ "$predicate_rc" -eq 0 ] || record_fail "FAIL: exactly one share with path /export is required in the Samba source config"
  predicate_rc=0
  predicate_out=$("${yq_e_cmd[@]}" '(([((.share // [])[] | (.options // [])[]) | select(type == "!!str") | downcase | select(test("^[[:space:]]*path[[:space:]]*="))] | length) == 0)' /cfg/samba.yml 2>/dev/null) || predicate_rc=$?
  [ "$predicate_rc" -eq 0 ] || record_fail "FAIL: Samba share options must not override 'path'"
  read_source_share_name || :

  # yq syntax, not jq: object keys are quoted strings (the jq-style
  # {user,uid,gid} shorthand does not lex in the image's yq). "group" is the
  # Linux group the image creates for the record (addgroup -g <gid> -S <group>).
  local auth_json global_json warning_json
  if ! auth_json=$("${yq_cmd[@]}" '.auth | map({"user": .user, "uid": .uid, "gid": .gid, "group": .group})' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not parse/extract Samba auth user/uid/gid/group"
    return 1
  fi
  if ! global_json=$("${yq_cmd[@]}" '.global' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not parse/extract Samba global lines"
    return 1
  fi

  # WARN-only operator policy (#4). This expression emits counts, never the
  # underlying guestok/validusers/password values or any share/user name.
  # Object keys are quoted strings, as in the projection above: a bare
  # `key:` inside an object constructor is a lexer error in the image's yq
  # (measured on the target image), which would turn this audit into a FAIL.
  if ! warning_json=$("${yq_cmd[@]}" '{
      "guestok_not_no": ([(.share // [])[] | select(.guestok != "no")] | length),
      "empty_validusers": ([(.share // [])[] | select((.validusers // "") == "")] | length),
      "empty_password": ([(.auth // [])[] | select(((.password // "") == "") and ((.password_file // "") == ""))] | length)
    }' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not evaluate the Samba WARN-only audit"
    return 1
  fi

  local guest_count validusers_count password_count
  if ! guest_count=$(printf '%s\n' "$warning_json" | jq -er '.guestok_not_no | numbers' 2>/dev/null) || \
     ! validusers_count=$(printf '%s\n' "$warning_json" | jq -er '.empty_validusers | numbers' 2>/dev/null) || \
     ! password_count=$(printf '%s\n' "$warning_json" | jq -er '.empty_password | numbers' 2>/dev/null); then
    record_fail "FAIL: Samba WARN-only audit did not return numeric counts"
    return 1
  fi
  case "$guest_count$validusers_count$password_count" in *[!0-9]*)
    record_fail "FAIL: Samba WARN-only audit returned a non-integer count"
    return 1 ;;
  esac
  [ "$guest_count" -eq 0 ] || warn "Samba shares with guestok != \"no\": $guest_count (accepted warning-only operator policy)"
  [ "$validusers_count" -eq 0 ] || warn "Samba shares with empty validusers: $validusers_count (accepted warning-only operator policy)"
  [ "$password_count" -eq 0 ] || warn "Samba auth entries with empty/null password and no password_file: $password_count (accepted warning-only operator policy)"

  # Forbidden operator overrides. The parameters below are owned by the
  # canonical Compose model; an operator line for any of them in global, or
  # plus force user/force group/path inside share options, contradicts the
  # contract before anything can measure it. Counted by yq inside the image,
  # named host-side by the same parameter sets. In both tools the match is
  # anchored at the line start, case-folded and tolerant to whitespace runs
  # (spaces and tabs around and inside the name): Samba itself accepts such
  # spellings, so a tab-obfuscated line is an override on the real server.
  local govr_count sovr_count raw_json
  if ! govr_count=$("${yq_cmd[@]}" '([(.global // [])[] | select(type == "!!str") | downcase | select(test("^[[:space:]]*(wide[[:space:]]+links|follow[[:space:]]+symlinks|allow[[:space:]]+insecure[[:space:]]+wide[[:space:]]+links|unix[[:space:]]+extensions|smb3[[:space:]]+unix[[:space:]]+extensions)[[:space:]]*="))] | length)' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not evaluate the Samba forbidden-global-override counter"
    return 1
  fi
  if ! raw_json=$("${yq_cmd[@]}" '[(.global // [])[] | select(type == "!!str")]' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not extract the Samba global lines for name matching"
    return 1
  fi
  forbidden_overrides "$govr_count" "$raw_json" \
    "wide links|follow symlinks|allow insecure wide links|unix extensions|smb3 unix extensions" \
    "global"
  if ! sovr_count=$("${yq_cmd[@]}" '([((.share // [])[] | (.options // [])[]) | select(type == "!!str") | downcase | select(test("^[[:space:]]*(force[[:space:]]+user|force[[:space:]]+group|wide[[:space:]]+links|follow[[:space:]]+symlinks|allow[[:space:]]+insecure[[:space:]]+wide[[:space:]]+links|unix[[:space:]]+extensions|smb3[[:space:]]+unix[[:space:]]+extensions|path)[[:space:]]*="))] | length)' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not evaluate the Samba forbidden-share-option counter"
    return 1
  fi
  if ! raw_json=$("${yq_cmd[@]}" '[((.share // [])[] | (.options // [])[]) | select(type == "!!str")]' /cfg/samba.yml 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not extract the Samba share option lines for name matching"
    return 1
  fi
  forbidden_overrides "$sovr_count" "$raw_json" \
    "force user|force group|wide links|follow symlinks|allow insecure wide links|unix extensions|smb3 unix extensions|path" \
    "share options"

  local force_user force_group
  if ! force_user=$(printf '%s\n' "$global_json" | jq -er '
      [ . // [] | .[] | strings
        | (try capture("^\\s*force\\s+user\\s*=\\s*(?<value>.*\\S)\\s*$"; "i").value catch empty)
      ] | if length == 1 then .[0] else error("force-user-count") end' 2>/dev/null); then
    record_fail "FAIL: Samba global must contain exactly one non-empty 'force user = ...' line"
    return 1
  fi
  if ! force_group=$(printf '%s\n' "$global_json" | jq -er '
      [ . // [] | .[] | strings
        | (try capture("^\\s*force\\s+group\\s*=\\s*(?<value>.*\\S)\\s*$"; "i").value catch empty)
      ] | if length == 1 then .[0] else error("force-group-count") end' 2>/dev/null); then
    record_fail "FAIL: Samba global must contain exactly one non-empty 'force group = ...' line"
    return 1
  fi
  valid_account_name "$force_user" || {
    record_fail "FAIL: Samba force user is not a supported Linux account name"
    return 1
  }
  valid_account_name "$force_group" || {
    record_fail "FAIL: Samba force group is not a supported Linux group name"
    return 1
  }

  local auth_count auth_uid auth_gid
  if ! auth_count=$(printf '%s\n' "$auth_json" | jq -er --arg user "$force_user" '
      if type == "array" then [.[] | select(.user == $user)] | length
      else error("auth-not-array") end' 2>/dev/null); then
    record_fail "FAIL: Samba auth extraction is not a JSON array"
    return 1
  fi
  [ "$auth_count" = 1 ] || {
    record_fail "FAIL: Samba auth must contain exactly one entry for force user '$force_user' (found $auth_count)"
    return 1
  }
  if ! auth_uid=$(printf '%s\n' "$auth_json" | jq -er --arg user "$force_user" '
      [.[] | select(.user == $user)][0].uid
      | if type == "number" or type == "string" then tostring else error("uid-type") end' 2>/dev/null) || \
     ! auth_gid=$(printf '%s\n' "$auth_json" | jq -er --arg user "$force_user" '
      [.[] | select(.user == $user)][0].gid
      | if type == "number" or type == "string" then tostring else error("gid-type") end' 2>/dev/null); then
    record_fail "FAIL: Samba auth entry for '$force_user' lacks scalar uid/gid"
    return 1
  fi
  checked_id "Samba auth uid for '$force_user'" "$auth_uid" || return 1
  checked_id "Samba auth gid for '$force_user'" "$auth_gid" || return 1
  [ "$auth_uid" = "$MARKER_UID" ] || record_fail "MISMATCH: Samba source auth user '$force_user' uid=$auth_uid, marker uid=$MARKER_UID"
  [ "$auth_gid" = "$MARKER_GID" ] || record_fail "MISMATCH: Samba source auth user '$force_user' gid=$auth_gid, marker gid=$MARKER_GID"

  # The image names the Linux group after the auth record's "group" field
  # (addgroup -g <gid> -S <group>), which need not equal the user name. Take
  # the force-group gid from the single auth record that declares that group;
  # with several declaring records the image keeps only the first addgroup, so
  # their gid fields could disagree. post-start independently checks the
  # effective numeric gid with getent group.
  local group_count group_gid
  if ! group_count=$(printf '%s\n' "$auth_json" | jq -er --arg group "$force_group" '
      [.[] | select(.group == $group)] | length' 2>/dev/null); then
    record_fail "FAIL: cannot resolve Samba force group against extracted auth records"
    return 1
  fi
  [ "$group_count" = 1 ] || {
    record_fail "FAIL: Samba auth must contain exactly one entry providing force group '$force_group' (found $group_count)"
    return 1
  }
  if ! group_gid=$(printf '%s\n' "$auth_json" | jq -er --arg group "$force_group" '
      [.[] | select(.group == $group)][0].gid
      | if type == "number" or type == "string" then tostring else error("group-gid-type") end' 2>/dev/null); then
    record_fail "FAIL: Samba auth entry providing force group '$force_group' lacks a scalar gid"
    return 1
  fi
  checked_id "Samba force-group source gid for '$force_group'" "$group_gid" || return 1
  [ "$group_gid" = "$MARKER_GID" ] || record_fail "MISMATCH: Samba source force group '$force_group' gid=$group_gid, marker gid=$MARKER_GID"

  log "Samba source identity readback complete for force user/group '$force_user'/'$force_group'"
  return 0
}

# Host-side semantic export boundary for SFTPGo bootstrap. BV/BC above remain
# the pinned-image structural/count checks; this jq program intentionally adds
# no new yq expression. It emits only static category codes and numeric array
# indexes. Usernames, passwords, addresses and all other file values stay out
# of both stdout and stderr, including jq parse/type errors (stderr suppressed).
check_sftpgo_bootstrap_semantics() { # <bootstrap-file>
  local bootstrap_file=$1 violations line category index found=0
  if ! violations=$(jq -er '
    def ipv4:
      test("\\A(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}\\z")
      and (split(".") | all(.[]; tonumber <= 255));
    def hextets:
      if . == "" then [] else split(":") end;
    def ipv6:
      (if contains(".") then
         split(":")
         | if (.[-1] | ipv4) then (.[0:-1] + ["0", "0"] | join(":")) else "!" end
       else . end)
      | split("::") as $parts
      | ($parts | map(hextets) | add) as $words
      | all($words[]; test("\\A[0-9A-Fa-f]{1,4}\\z"))
        and ((($parts | length) == 1 and ($words | length) == 8)
          or (($parts | length) == 2 and ($words | length) < 8));
    # A zero-length prefix covers the entire address family after masking.
    def ip_violation:
      if type != "string" then "ip-type"
      else split("/") as $parts
        | ($parts[0] // "") as $address
        | ($address | contains(":")) as $v6
        | if (($parts | length) > 2)
             or (if $v6 then ($address | ipv6 | not) else ($address | ipv4 | not) end)
          then "ip-form"
          elif ($parts | length) == 1 then empty
          elif ($parts[1] | test("\\A(?:0|[1-9][0-9]{0,2})\\z") | not) then "ip-form"
          elif $parts[1] == "0" then "wildcard"
          elif ($parts[1] | tonumber) > (if $v6 then 128 else 32 end) then "ip-form"
          else empty end
      end;
    [
      (if ([keys_unsorted[] | select(. as $key | ["admins", "users", "ip_lists", "version"] | index($key) | not)] | length) > 0
       then "top-level" else empty end),
      ((.users // []) | to_entries[] | .key as $index | .value as $user |
        (if $user.home_dir != "/export" then "home-dir:\($index)" else empty end),
        (if ($user | has("virtual_folders")) and ($user.virtual_folders != null) then
           if ($user.virtual_folders | type) == "array" then
             if ($user.virtual_folders | length) > 0 then "virtual-folders:\($index)" else empty end
           else "virtual-folders:\($index)" end
         else empty end),
        (if ($user | has("filesystem")) and ($user.filesystem != null) then "filesystem:\($index)" else empty end),
        # Existing groups can supply a filesystem or virtual folders even when
        # this file contains no top-level group definitions.
        (if $user.groups == null or $user.groups == [] then empty else "groups:\($index)" end),
        (if ($user.permissions | type) != "object" then "permissions:\($index)"
         elif ($user.permissions | keys) != ["/"] then "permissions:\($index)"
         elif ($user.permissions["/"] | type) != "array" then "permissions:\($index)"
         elif ([$user.permissions["/"][] | . as $permission
                | select(($permission | type) != "string" or (["create_symlinks", "chmod", "chown", "*"] | index($permission)))] | length) > 0
         then "forbidden-permission:\($index)" else empty end)),
      ((.ip_lists // []) | to_entries[] | .key as $index |
        (.value.ipornet | ip_violation) + ":\($index)")
    ] | if length == 0 then "OK" else .[] end' "$bootstrap_file" 2>/dev/null); then
    record_fail "FAIL: SFTPGo bootstrap export semantics could not be evaluated host-side; contents were not printed"
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    [ "$line" != OK ] || continue
    category=${line%%:*}
    index=
    if [ "$category" != "$line" ]; then index=${line#*:}; fi
    if [ "$category" != top-level ]; then
      case "$index" in
        ''|*[!0-9]*)
          record_fail "FAIL: SFTPGo bootstrap semantic checker returned an invalid violation index"
          found=1
          continue ;;
      esac
    fi
    case "$category" in
      top-level)
        record_fail "FAIL: SFTPGo bootstrap has unsupported top-level sections; only admins, users, ip_lists and version are allowed" ;;
      home-dir)
        record_fail "FAIL: SFTPGo bootstrap user index $index must have home_dir exactly /export" ;;
      virtual-folders)
        record_fail "FAIL: SFTPGo bootstrap user index $index declares virtual_folders; only absent, null or an empty array is allowed" ;;
      filesystem)
        record_fail "FAIL: SFTPGo bootstrap user index $index declares a filesystem override; only absent or null is allowed" ;;
      permissions)
        record_fail "FAIL: SFTPGo bootstrap user index $index permissions must be an object with the single key / and a list of string rights" ;;
      forbidden-permission)
        record_fail "FAIL: SFTPGo bootstrap user index $index permissions contain a forbidden or non-string right (create_symlinks, chmod, chown and * are forbidden)" ;;
      groups)
        record_fail "FAIL: SFTPGo bootstrap user index $index declares group mappings; only absent, null or an empty array is allowed" ;;
      ip-type)
        record_fail "FAIL: SFTPGo bootstrap ip_lists index $index must provide ipornet as a string" ;;
      ip-form)
        record_fail "FAIL: SFTPGo bootstrap ip_lists index $index must provide a valid IP address or CIDR prefix" ;;
      wildcard)
        record_fail "FAIL: SFTPGo bootstrap ip_lists index $index uses a forbidden wildcard allowlist network (prefix length zero)" ;;
      *)
        record_fail "FAIL: SFTPGo bootstrap semantic checker returned an unrecognized violation category" ;;
    esac
    found=1
  done <<< "$violations"
  return "$found"
}

pre_up_sftpgo() {
  local config_dir=$SFTPGO_CONFIG_SOURCE
  local bootstrap_file=$config_dir/bootstrap.json

  # Checked before any docker run: a missing bind source would otherwise be
  # created by the daemon.
  if [ -L "$config_dir" ] || [ ! -d "$config_dir" ]; then
    record_fail "FAIL: SFTPGo config directory is missing, not a directory, or a symlink: $config_dir"
    return 1
  fi
  if [ -L "$bootstrap_file" ] || [ ! -f "$bootstrap_file" ]; then
    record_fail "FAIL: SFTPGo bootstrap file is missing, non-regular, or a symlink: $bootstrap_file"
    return 1
  fi

  # Only /bs read-only is exposed and only yq is executed. The exit-status
  # form (yq -e) is mandatory here: with a JSON output format a false result
  # still exits 0 (measured on the target image).
  local yq_bs_cmd=("${DOCKER_CMD[@]}" run --rm --entrypoint yq
                   -v "$config_dir:/bs:ro" "$SAMBA_IMAGE")
  local predicate_rc=0 counts_json admins users ip_lists
  "${yq_bs_cmd[@]}" -e '((type == "!!map") and ((.admins | type) == "!!seq") and ((.users | type) == "!!seq") and ((.ip_lists | type) == "!!seq") and ((.admins | length) > 0) and ((.ip_lists | length) > 0) and ([.admins[] | ((type == "!!map") and has("username") and has("password"))] | all) and ([.users[] | ((type == "!!map") and has("username") and has("home_dir") and has("permissions"))] | all) and ([.ip_lists[] | ((type == "!!map") and has("ipornet") and (.type == 1) and (.mode == 1))] | all))' /bs/bootstrap.json > /dev/null 2>&1 || predicate_rc=$?
  if [ "$predicate_rc" -ne 0 ]; then
    record_fail "FAIL: pinned-image yq rejected the SFTPGo bootstrap file (rc=$predicate_rc): expected a JSON object with non-empty admins and ip_lists and structurally complete users and ip_lists entries; contents were not printed"
    return 1
  fi

  # Counts only: no username, password or address ever leaves the file.
  if ! counts_json=$("${yq_bs_cmd[@]}" --output-format=json e '{"admins": (.admins | length), "users": (.users | length), "ip_lists": (.ip_lists | length)}' /bs/bootstrap.json 2>/dev/null); then
    record_fail "FAIL: pinned-image yq could not evaluate the SFTPGo bootstrap counters"
    return 1
  fi
  if ! admins=$(printf '%s\n' "$counts_json" | jq -er '.admins | numbers' 2>/dev/null) || \
     ! users=$(printf '%s\n' "$counts_json" | jq -er '.users | numbers' 2>/dev/null) || \
     ! ip_lists=$(printf '%s\n' "$counts_json" | jq -er '.ip_lists | numbers' 2>/dev/null); then
    record_fail "FAIL: SFTPGo bootstrap counters did not return numeric counts"
    return 1
  fi
  case "$admins$users$ip_lists" in *[!0-9]*)
    record_fail "FAIL: SFTPGo bootstrap counters returned a non-integer count"
    return 1 ;;
  esac
  log "SFTPGo bootstrap counts: admins=$admins users=$users ip_lists=$ip_lists"
  [ "$admins" -ge 1 ] || record_fail "FAIL: SFTPGo bootstrap must declare at least one admin (found $admins)"
  [ "$ip_lists" -ge 1 ] || record_fail "FAIL: SFTPGo bootstrap must declare at least one ip_lists entry (found $ip_lists): the allowlist is enabled and an empty list denies every source, including the healthcheck"
  check_sftpgo_bootstrap_semantics "$bootstrap_file" || return 1
  log "SFTPGo bootstrap export boundary verified: users are rooted at /export without virtual-folder/filesystem escapes; permissions and allowlist are bounded"
  return 0
}

if [ "$PHASE" = pre-up ]; then
  SFTPGO_USER=
  if ! SFTPGO_USER=$(printf '%s\n' "$RENDERED_JSON" | jq -er '
      .services.sftpgo.user | strings | select(length > 0)' 2>/dev/null); then
    fail_now "rendered Compose services.sftpgo.user is missing or not a non-empty string"
  fi
  SAMBA_IMAGE=
  if ! SAMBA_IMAGE=$(printf '%s\n' "$RENDERED_JSON" | jq -er '
      .services.samba.image | strings | select(length > 0)' 2>/dev/null); then
    fail_now "rendered Compose services.samba.image is missing or not a non-empty string"
  fi
  case "$SAMBA_IMAGE" in *[[:space:]]*) fail_now "rendered Samba image ref contains whitespace" ;; esac

  for mount_service in devbox samba sftpgo; do
    check_rendered_mount_set "$mount_service"
  done

  sftpgo_uid=${SFTPGO_USER%%:*}
  sftpgo_gid=${SFTPGO_USER#*:}
  if [ "$sftpgo_gid" = "$SFTPGO_USER" ] || [ "${sftpgo_gid#*:}" != "$sftpgo_gid" ]; then
    record_fail "FAIL: rendered Compose services.sftpgo.user '$SFTPGO_USER' is not a UID:GID pair"
  elif checked_id "rendered SFTPGo user uid" "$sftpgo_uid" && checked_id "rendered SFTPGo user gid" "$sftpgo_gid"; then
    if [ "$sftpgo_uid:$sftpgo_gid" != "$EXPECTED_IDENTITY" ]; then
      record_fail "MISMATCH: rendered SFTPGo user '$SFTPGO_USER', expected exactly '$EXPECTED_IDENTITY' from marker"
    else
      log "rendered SFTPGo user matches marker: $EXPECTED_IDENTITY"
    fi
  fi

  pre_up_samba || :
  pre_up_sftpgo || :

  if [ "$FAIL_WITHOUT_BLOCK" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
  fi
  echo "RESULT: PASS"
  exit 0
fi

# ---------------------------------------------------------------------------
# post-start helpers and visible status accumulation.
# ---------------------------------------------------------------------------
MISMATCH_SERVICES= NOT_PROVEN_SERVICES=
append_service() { # <list-variable-name> <service>
  local variable=$1 service=$2 current
  current=${!variable}
  case " $current " in *" $service "*) return 0 ;; esac
  if [ -n "$current" ]; then printf -v "$variable" '%s %s' "$current" "$service"
  else printf -v "$variable" '%s' "$service"; fi
}
mark_mismatch() { # <service> <detail>
  err "MISMATCH: $2"
  append_service MISMATCH_SERVICES "$1"
}
mark_not_proven() { # <service> <detail>
  err "NOT PROVEN: $2"
  append_service NOT_PROVEN_SERVICES "$1"
}

CONTAINER_ID= CONTAINER_REASON=
running_container_id() { # <service>; sets CONTAINER_ID/CONTAINER_REASON
  local service=$1 ids
  CONTAINER_ID= CONTAINER_REASON=
  if ! ids=$("${COMPOSE_CMD[@]}" ps --status running -q "$service" 2>/dev/null); then
    CONTAINER_REASON="docker compose ps failed for $service"
    return 1
  fi
  if [ -z "$ids" ]; then
    CONTAINER_REASON="$service container is absent or not running"
    return 1
  fi
  if [[ "$ids" == *$'\n'* ]]; then
    CONTAINER_REASON="multiple running container IDs returned for $service"
    return 1
  fi
  CONTAINER_ID=$ids
  return 0
}

# actual_bind_source <container-id> <target>: the bind a RUNNING container
# really carries at that container path (ABSENT / DUPLICATE / NOT-A-BIND, or
# the source); non-zero when the mounts cannot be read at all. devbox uses this
# focused readback; the writers use the exact-set checker below.
actual_bind_source() { # <container-id> <target>
  local mounts_json
  if ! mounts_json=$("${DOCKER_CMD[@]}" inspect --format '{{json .Mounts}}' "$1" 2>/dev/null); then
    return 1
  fi
  printf '%s\n' "$mounts_json" | jq -er --arg target "$2" '
    [ .[] | select((.Destination | strings) == $target) ]
    | if length == 0 then "ABSENT"
      elif length > 1 then "DUPLICATE"
      elif (.[0].Type != "bind") then "NOT-A-BIND"
      else (.[0].Source | strings | gsub("//+"; "/") | if . == "/" then . else gsub("/+$"; "") end) end' 2>/dev/null
}

canonical_actual_mounts() { # docker inspect '{{json .Mounts}}' on stdin
  jq -cSer '
    def normalized_source: gsub("//+"; "/") | if . == "/" then . else gsub("/+$"; "") end;
    [ .[]
      | if ((.Type | type) != "string" or (.Destination | type) != "string") then error("mount-shape")
        elif .Type != "bind" then {"type":.Type,"source":null,"target":.Destination,"read_only":null}
        elif ((.Source | type) != "string" or (.RW | type) != "boolean") then error("mount-shape")
        else {"type":"bind","source":(.Source | normalized_source),"target":.Destination,"read_only":(.RW | not)}
        end ]
    | sort_by(.target, .source, .read_only)' 2>/dev/null
}

# A running writer must carry exactly the canonical whitelist, in both the
# rendered file and docker inspect .Mounts. The focused diagnostics preserve
# the absent/duplicate/non-bind/source/mode reasons; the final exact-set record
# also catches additional targets and anonymous/named volumes. Every confirmed
# drift is a mismatch (writer block), while an unreadable inspect is NOT PROVEN.
check_writer_rendered_mounts() { # <service>; no runtime dependency
  local service=$1 expected_set rendered_set
  if ! expected_set=$(expected_mount_set "$service") || ! rendered_set=$(canonical_rendered_mounts "$service"); then
    mark_not_proven "$service" "rendered Compose mount set for $service is unreadable"
    return 0
  fi
  if [ "$rendered_set" != "$expected_set" ]; then
    record_fail "FAIL: rendered Compose $service mount set differs from the exact source/target/read-only bind whitelist"
    return 1
  fi
  return 0
}

check_service_mounts() { # <samba|sftpgo>; uses CONTAINER_ID of <service>
  local service=$1 first_target targets target expected_source expected_mode
  local mounts_json actual_set expected_set actual_source actual_mode shown
  case "$service" in
    samba)
      first_target=/etc/g9s/files
      targets="/etc/g9s/files /data /export/home /export/workspaces" ;;
    sftpgo)
      first_target=/etc/g9s/files
      targets="/etc/g9s/files /var/lib/sftpgo /export/home /export/workspaces" ;;
    *)
      mark_not_proven "$service" "no exact mount whitelist is defined for $service"
      return 0 ;;
  esac
  if ! expected_set=$(expected_mount_set "$service"); then
    mark_not_proven "$service" "internal exact mount whitelist is unavailable for $service"
    return 0
  fi
  if ! mounts_json=$("${DOCKER_CMD[@]}" inspect --format '{{json .Mounts}}' "$CONTAINER_ID" 2>/dev/null); then
    mark_not_proven "$service" "docker inspect .Mounts for $service:$first_target is unreadable"
    return 0
  fi
  if ! actual_set=$(printf '%s\n' "$mounts_json" | canonical_actual_mounts); then
    mark_not_proven "$service" "docker inspect .Mounts for $service:$first_target is unreadable or has an invalid mount shape"
    return 0
  fi
  [ "$actual_set" != "$expected_set" ] || return 0

  for target in $targets; do
    case "$service:$target" in
      samba:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/samba/config; expected_mode=ro ;;
      samba:/data) expected_source=$RENDERED_ROOT/services/samba/state; expected_mode=rw ;;
      sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/sftpgo/config; expected_mode=ro ;;
      sftpgo:/var/lib/sftpgo) expected_source=$RENDERED_ROOT/services/sftpgo/state; expected_mode=rw ;;
      *:/export/home) expected_source=$RENDERED_ROOT/home; expected_mode=rw ;;
      *:/export/workspaces) expected_source=$RENDERED_ROOT/workspaces; expected_mode=rw ;;
    esac
    if ! actual_source=$(printf '%s\n' "$actual_set" | jq -er --arg target "$target" '
        [ .[] | select(.target == $target) ]
        | if length == 0 then "ABSENT"
          elif length > 1 then "DUPLICATE"
          elif .[0].type != "bind" then "NOT-A-BIND"
          else .[0].source end' 2>/dev/null); then
      mark_not_proven "$service" "canonical mount detail for $service:$target is unreadable"
      continue
    fi
    case "$actual_source" in
      ABSENT)
        mark_mismatch "$service" "running $service container carries no mount at $target; exact whitelist requires '$expected_source'" ;;
      DUPLICATE)
        mark_mismatch "$service" "running $service container carries several mounts at $target" ;;
      NOT-A-BIND)
        mark_mismatch "$service" "running $service container carries a non-bind mount at $target; exact whitelist requires '$expected_source'" ;;
      *)
        shown=$(printable "$actual_source")
        [ "$actual_source" = "$expected_source" ] || mark_mismatch "$service" "running $service container mounts '$shown' at $target; exact whitelist requires '$expected_source'"
        if ! actual_mode=$(printf '%s\n' "$actual_set" | jq -er --arg target "$target" '
            [ .[] | select(.target == $target) ][0].read_only
            | if . == true then "ro" elif . == false then "rw" else error("mount-mode") end' 2>/dev/null); then
          mark_not_proven "$service" "canonical mount mode for $service:$target is unreadable"
        else
          [ "$actual_mode" = "$expected_mode" ] || mark_mismatch "$service" "running $service container mount at $target is $actual_mode; exact whitelist requires $expected_mode"
        fi ;;
    esac
  done
  mark_mismatch "$service" "running $service mount set differs from the exact bind whitelist (missing, additional, non-bind, source or read-write drift)"
  return 0
}

# devbox is the tree owner, not a writer of this preflight: a devbox that runs
# on another host root is a FAIL, but devbox is never stopped and no writer is
# blocked for it alone.
check_devbox_mount() {
  local rendered actual mounts_json rendered_set expected_set actual_set
  # A runtime readback failure must not hide a known rendered mismatch.
  if ! expected_set=$(expected_mount_set devbox); then
    mark_not_proven devbox "internal exact mount whitelist is unavailable for devbox"
    return 0
  fi
  if ! rendered_set=$(canonical_rendered_mounts devbox); then
    mark_not_proven devbox "rendered Compose devbox mount set became unreadable"
  elif [ "$rendered_set" != "$expected_set" ]; then
    record_fail "FAIL: rendered Compose devbox mount set differs from the single canonical root bind. devbox is not stopped and no writer is blocked for this alone"
  fi
  running_container_id devbox || { mark_not_proven devbox "$CONTAINER_REASON"; return 0; }
  if ! rendered=$(rendered_bind_source devbox /var/lib/devbox); then
    mark_not_proven devbox "rendered Compose devbox bind became unreadable"
    return 0
  fi
  if ! actual=$(actual_bind_source "$CONTAINER_ID" /var/lib/devbox); then
    mark_not_proven devbox "docker inspect .Mounts for devbox:/var/lib/devbox is unreadable"
    return 0
  fi
  case "$actual" in
    ABSENT|DUPLICATE|NOT-A-BIND)
      record_fail "FAIL: running devbox container does not carry a single bind mount at /var/lib/devbox ($(printable "$actual")); rendered Compose binds '$(printable "$rendered")'. devbox is not stopped and no writer is blocked for this alone" ;;
    *)
      [ "$actual" = "$rendered" ] || record_fail "FAIL: running devbox container mounts '$(printable "$actual")' at /var/lib/devbox but the rendered Compose file binds '$(printable "$rendered")' (two different roots). devbox is not stopped and no writer is blocked for this alone" ;;
  esac

  if ! mounts_json=$("${DOCKER_CMD[@]}" inspect --format '{{json .Mounts}}' "$CONTAINER_ID" 2>/dev/null); then
    mark_not_proven devbox "docker inspect full .Mounts for devbox is unreadable"
    return 0
  fi
  if ! actual_set=$(printf '%s\n' "$mounts_json" | canonical_actual_mounts); then
    mark_not_proven devbox "docker inspect full .Mounts for devbox has an invalid mount shape"
    return 0
  fi
  [ "$actual_set" = "$expected_set" ] || record_fail "FAIL: running devbox container mount set differs from the single rendered bind '$(printable "$rendered") -> /var/lib/devbox' (additional, non-bind or read-write drift). devbox is not stopped and no writer is blocked for this alone"
  return 0
}

TESTPARM_OUT= TESTPARM_VALUE=
extract_testparm_value() { # <parameter>; 0 unique, 1 absent/empty, 2 conflict
  local parameter=$1 line value found=0
  TESTPARM_VALUE=
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ ^[[:space:]]*${parameter}[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      value=${BASH_REMATCH[1]}
      value=${value%$'\r'}
      while [[ $value == *[[:space:]] ]]; do value=${value%?}; done
      [ -n "$value" ] || continue
      if [ "$found" -eq 0 ]; then
        TESTPARM_VALUE=$value
        found=1
      elif [ "$TESTPARM_VALUE" != "$value" ]; then
        return 2
      fi
    fi
  done <<< "$TESTPARM_OUT"
  [ "$found" -eq 1 ] || return 1
  return 0
}

# Required effective Samba value (product contract, not advisory). The value
# is compared exactly as Samba reports it; the test builtin stays
# case-sensitive under nocasematch.
require_samba_testparm() { # <parameter> <required value>
  local parameter=$1 required=$2 rc
  extract_testparm_value "$parameter"; rc=$?
  case "$rc" in
    2) mark_mismatch samba "effective Samba '$parameter' has conflicting values between reported sections; required '$required'" ;;
    1) mark_not_proven samba "effective Samba '$parameter' is absent/empty in testparm -sv" ;;
    0) [ "$TESTPARM_VALUE" = "$required" ] || mark_mismatch samba "effective Samba '$parameter' is '$TESTPARM_VALUE', required '$required'" ;;
  esac
  return 0
}

# Effective share composition from the captured testparm -sv output. Section
# headers are bracketed names at column 0; parameters are indented. [global]
# and the image's print-service sections are not shares. Only the count, the
# share name and the path leave this parser; testparm output is never dumped.
EFFECTIVE_SHARE_COUNT=0 EFFECTIVE_SHARE_NAME= EFFECTIVE_SHARE_PATH= EFFECTIVE_SHARE_PATH_STATE=
read_effective_shares() { # parses TESTPARM_OUT
  local line name value in_share=0
  EFFECTIVE_SHARE_COUNT=0 EFFECTIVE_SHARE_NAME= EFFECTIVE_SHARE_PATH= EFFECTIVE_SHARE_PATH_STATE=absent
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    line=${line%"${line##*[! ]}"}
    case "$line" in
      \[*\])
        name=${line#\[}; name=${name%\]}
        case "$name" in global|printers|print\$) in_share=0; continue ;; esac
        in_share=1
        EFFECTIVE_SHARE_COUNT=$((EFFECTIVE_SHARE_COUNT + 1))
        if [ "$EFFECTIVE_SHARE_COUNT" -eq 1 ]; then EFFECTIVE_SHARE_NAME=$name; fi
        ;;
      *)
        [ "$in_share" -eq 1 ] || continue
        [[ $line =~ ^[[:space:]]*path[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
        value=${BASH_REMATCH[1]}
        while [[ $value == *[[:space:]] ]]; do value=${value%?}; done
        [ -n "$value" ] || continue
        [ "$EFFECTIVE_SHARE_COUNT" -eq 1 ] || continue
        case "$EFFECTIVE_SHARE_PATH_STATE" in
          absent) EFFECTIVE_SHARE_PATH=$value; EFFECTIVE_SHARE_PATH_STATE=single ;;
          single) [ "$EFFECTIVE_SHARE_PATH" = "$value" ] || EFFECTIVE_SHARE_PATH_STATE=conflict ;;
        esac
        ;;
    esac
  done <<< "$TESTPARM_OUT"
  return 0
}

# The running Samba must serve exactly one share section, rooted at /export
# and named as the source config declares (the pre-up ONE check rejected any
# other SOURCE; this is the same requirement read back after the start).
# Absent readback is NOT PROVEN; another count, a conflicting/wrong path or a
# wrong name is an actual mismatch that blocks Samba.
check_effective_share() {
  local service=samba shown
  read_effective_shares
  if [ "$EFFECTIVE_SHARE_COUNT" -eq 0 ]; then
    mark_not_proven "$service" "no share section is reported by testparm -sv"
    return 0
  fi
  shown=$(printable "$EFFECTIVE_SHARE_NAME")
  if [ "$EFFECTIVE_SHARE_COUNT" -ne 1 ]; then
    mark_mismatch "$service" "effective Samba serves $EFFECTIVE_SHARE_COUNT share sections (first share name: '$shown'), exactly one is required"
    return 0
  fi
  # The path and the name of the single share are independent readbacks.
  local path_ok=0 name_ok=0
  case "$EFFECTIVE_SHARE_PATH_STATE" in
    conflict) mark_mismatch "$service" "effective share '$shown' reports conflicting path values in testparm -sv; exactly '/export' is required" ;;
    single)
      if [ "$EFFECTIVE_SHARE_PATH" = /export ]; then path_ok=1
      else mark_mismatch "$service" "effective share '$shown' is rooted at '$(printable "$EFFECTIVE_SHARE_PATH")', required '/export'"; fi ;;
    *) mark_not_proven "$service" "effective share '$shown' reports no path in testparm -sv" ;;
  esac
  if [ -z "$SOURCE_SHARE_NAME" ]; then
    mark_not_proven "$service" "the source share name is unreadable, so the effective share name '$shown' cannot be compared"
  elif [ "$EFFECTIVE_SHARE_NAME" = "$SOURCE_SHARE_NAME" ]; then
    name_ok=1
  else
    mark_mismatch "$service" "effective share name '$shown' differs from the source share name '$(printable "$SOURCE_SHARE_NAME")'"
  fi
  [ "$path_ok" = 1 ] && [ "$name_ok" = 1 ] || return 0
  log "Samba effective share composition confirmed: one share '$shown' rooted at /export"
  return 0
}

check_samba_post() {
  local service=samba rendered_drift=0
  check_writer_rendered_mounts "$service" || rendered_drift=1
  running_container_id "$service" || { mark_not_proven "$service" "$CONTAINER_REASON"; return 0; }

  if [ "$rendered_drift" = 1 ]; then
    mark_mismatch "$service" "running writer has a noncanonical rendered mount set"
  fi
  check_service_mounts "$service"

  # Every readback below is an independent channel: one that is unavailable is
  # NOT PROVEN for its own values and never suppresses a confirmed mismatch
  # reported by another channel of the same writer.
  local rc effective_force_user= effective_force_group=
  local passwd_out passwd_uid= passwd_gid= group_out group_gid=
  if ! TESTPARM_OUT=$("${COMPOSE_CMD[@]}" exec -T samba testparm -sv 2>/dev/null); then
    mark_not_proven "$service" "testparm -sv readback failed"
    return 0
  fi
  extract_testparm_value "force user"; rc=$?
  case "$rc" in
    0) effective_force_user=$TESTPARM_VALUE ;;
    2) mark_mismatch "$service" "effective Samba force user differs between reported sections" ;;
    *) mark_not_proven "$service" "effective Samba force user is absent/empty in testparm -sv" ;;
  esac
  extract_testparm_value "force group"; rc=$?
  case "$rc" in
    0) effective_force_group=$TESTPARM_VALUE ;;
    2) mark_mismatch "$service" "effective Samba force group differs between reported sections" ;;
    *) mark_not_proven "$service" "effective Samba force group is absent/empty in testparm -sv" ;;
  esac
  if [ -n "$effective_force_user" ] && ! valid_account_name "$effective_force_user"; then
    mark_not_proven "$service" "effective force user is not a supported Linux account name"
    effective_force_user=
  fi
  if [ -n "$effective_force_group" ] && ! valid_account_name "$effective_force_group"; then
    mark_not_proven "$service" "effective force group is not a supported Linux group name"
    effective_force_group=
  fi

  # Informational security readback (kept for the operator log). The same
  # values are ENFORCED right below: a deviation or conflicting reported values
  # are mismatches that block Samba; an absent value is NOT PROVEN. Never dump
  # the rest of testparm output.
  local info_value
  if extract_testparm_value "wide links"; then info_value=$TESTPARM_VALUE; else info_value="not uniquely reported"; fi
  log "Samba effective wide links = $info_value (required: No)"
  if extract_testparm_value "follow symlinks"; then info_value=$TESTPARM_VALUE; else info_value="not uniquely reported"; fi
  log "Samba effective follow symlinks = $info_value (required: Yes)"
  require_samba_testparm "wide links" "No"
  require_samba_testparm "follow symlinks" "Yes"
  require_samba_testparm "allow insecure wide links" "No"
  require_samba_testparm "fruit:nfs_aces" "no"
  require_samba_testparm "create mask" "0664"
  require_samba_testparm "force create mode" "0664"
  require_samba_testparm "directory mask" "0775"
  require_samba_testparm "force directory mode" "0775"
  check_effective_share
  # Numeric identity: the passwd and the group lookups depend on their own
  # name only, so each is read whenever that name is uniquely known.
  if [ -z "$effective_force_user" ] && [ -z "$effective_force_group" ]; then
    return 0
  fi
  if [ -n "$effective_force_user" ]; then
    if ! passwd_out=$("${COMPOSE_CMD[@]}" exec -T samba getent passwd "$effective_force_user" 2>/dev/null); then
      mark_not_proven "$service" "getent passwd failed for effective force user '$effective_force_user'"
    elif [[ "$passwd_out" == *$'\n'* ]]; then
      mark_not_proven "$service" "getent passwd returned multiple records for effective force user"
    else
      IFS=: read -r _ _ passwd_uid passwd_gid _ <<< "$passwd_out"
      if checked_id "effective Samba force user '$effective_force_user' uid" "$passwd_uid" &&
         checked_id "effective Samba force user '$effective_force_user' primary gid" "$passwd_gid"; then
        [ "$passwd_uid" = "$MARKER_UID" ] || mark_mismatch "$service" "effective Samba force user '$effective_force_user' uid=$passwd_uid, marker uid=$MARKER_UID"
        [ "$passwd_gid" = "$MARKER_GID" ] || mark_mismatch "$service" "effective Samba force user '$effective_force_user' primary gid=$passwd_gid, marker gid=$MARKER_GID"
      else
        passwd_uid= passwd_gid=
      fi
    fi
  fi
  if [ -n "$effective_force_group" ]; then
    if ! group_out=$("${COMPOSE_CMD[@]}" exec -T samba getent group "$effective_force_group" 2>/dev/null); then
      mark_not_proven "$service" "getent group failed for effective force group '$effective_force_group'"
    elif [[ "$group_out" == *$'\n'* ]]; then
      mark_not_proven "$service" "getent group returned multiple records for effective force group"
    else
      IFS=: read -r _ _ group_gid _ <<< "$group_out"
      if checked_id "effective Samba force group '$effective_force_group' gid" "$group_gid"; then
        [ "$group_gid" = "$MARKER_GID" ] || mark_mismatch "$service" "effective Samba force group '$effective_force_group' gid=$group_gid, marker gid=$MARKER_GID"
      else
        group_gid=
      fi
    fi
  fi
  [ -n "$passwd_uid$passwd_gid$group_gid" ] || return 0
  log "Samba effective numeric identity readback: uid=${passwd_uid:-?} primary-gid=${passwd_gid:-?} force-group-gid=${group_gid:-?}"
}

check_sftpgo_post() {
  local service=sftpgo rendered_drift=0
  check_writer_rendered_mounts "$service" || rendered_drift=1
  running_container_id "$service" || { mark_not_proven "$service" "$CONTAINER_REASON"; return 0; }

  if [ "$rendered_drift" = 1 ]; then
    mark_mismatch "$service" "running writer has a noncanonical rendered mount set"
  fi
  check_service_mounts "$service"

  # The configured user, the runtime ids and the bootstrap log are independent
  # channels: a failed readback is NOT PROVEN for its own value and never
  # suppresses a confirmed mismatch from another one.
  local configured_user= user_uid user_gid
  if ! configured_user=$("${DOCKER_CMD[@]}" inspect --format '{{.Config.User}}' "$CONTAINER_ID" 2>/dev/null); then
    mark_not_proven "$service" "docker inspect .Config.User failed"
    configured_user=
  elif [[ "$configured_user" == *$'\n'* || "$configured_user" == *$'\r'* ]]; then
    # One value is expected: several lines are not an identity.
    record_fail "FAIL: SFTPGo container .Config.User is not a single value"
    configured_user=
  elif [ -z "$configured_user" ]; then
    # Empty means the image default user: not the marker identity.
    mark_mismatch "$service" "SFTPGo container .Config.User is empty (image default user), marker expects '$EXPECTED_IDENTITY'"
  else
    user_uid=${configured_user%%:*}
    user_gid=${configured_user#*:}
    if [ "$user_gid" = "$configured_user" ] || [ "${user_gid#*:}" != "$user_gid" ]; then
      record_fail "FAIL: SFTPGo container .Config.User '$(printable "$configured_user")' is not a UID:GID pair"
    elif checked_id "SFTPGo container .Config.User uid" "$user_uid" && checked_id "SFTPGo container .Config.User gid" "$user_gid"; then
      [ "$configured_user" = "$EXPECTED_IDENTITY" ] || mark_mismatch "$service" "SFTPGo container .Config.User='$(printable "$configured_user")', marker expects '$EXPECTED_IDENTITY'"
    fi
  fi

  # The runtime ids and the bootstrap log are likewise independent.
  local runtime_uid= runtime_gid=
  if ! runtime_uid=$("${COMPOSE_CMD[@]}" exec -T sftpgo id -u 2>/dev/null) || [ -z "$runtime_uid" ]; then
    mark_not_proven "$service" "runtime id -u readback failed or returned nothing"
    runtime_uid=
  fi
  if ! runtime_gid=$("${COMPOSE_CMD[@]}" exec -T sftpgo id -g 2>/dev/null) || [ -z "$runtime_gid" ]; then
    mark_not_proven "$service" "runtime id -g readback failed or returned nothing"
    runtime_gid=
  fi
  if [ -n "$runtime_uid" ]; then
    if checked_id "SFTPGo runtime uid" "$runtime_uid"; then
      [ "$runtime_uid" = "$MARKER_UID" ] || mark_mismatch "$service" "SFTPGo runtime uid=$runtime_uid, marker uid=$MARKER_UID"
    else
      runtime_uid=
    fi
  fi
  if [ -n "$runtime_gid" ]; then
    if checked_id "SFTPGo runtime gid" "$runtime_gid"; then
      [ "$runtime_gid" = "$MARKER_GID" ] || mark_mismatch "$service" "SFTPGo runtime gid=$runtime_gid, marker gid=$MARKER_GID"
    else
      runtime_gid=
    fi
  fi
  [ -z "$runtime_uid$runtime_gid" ] || log "SFTPGo effective identity readback: Config.User=$(printable "${configured_user:-unknown}") runtime=${runtime_uid:-?}:${runtime_gid:-?}"

  # Bootstrap fail-loud. The upstream service only logs a failed load and
  # keeps running on the previous database content, so the log of THIS
  # container start decides: the failure line is a mismatch; without the
  # success line nothing proves the load (rotated log, loaddata not
  # configured), which is NOT PROVEN, never PASS.
  local started_at sftpgo_logs_out
  if ! started_at=$("${DOCKER_CMD[@]}" inspect --format '{{.State.StartedAt}}' "$CONTAINER_ID" 2>/dev/null) || [ -z "$started_at" ]; then
    mark_not_proven "$service" "docker inspect .State.StartedAt failed"
    return 0
  fi
  if ! sftpgo_logs_out=$("${COMPOSE_CMD[@]}" logs --no-log-prefix --since "$started_at" sftpgo 2>/dev/null); then
    mark_not_proven "$service" "docker compose logs failed for $service"
    return 0
  fi
  case "$sftpgo_logs_out" in
    *"unable to load initial data"*)
      mark_mismatch "$service" "SFTPGo bootstrap not loaded: the container log since its start carries 'unable to load initial data'" ;;
    *"data loaded from file"*)
      log "SFTPGo bootstrap load confirmed by the container log since its start" ;;
    *)
      mark_not_proven "$service" "the SFTPGo container log since its start carries neither 'data loaded from file' nor 'unable to load initial data'; bootstrap load not proven" ;;
  esac
  return 0
}

# Failure to read the Samba reference must not suppress independent checks.
if ! SAMBA_IMAGE=$(printf '%s\n' "$RENDERED_JSON" | jq -er '
    .services.samba.image | strings | select(length > 0)' 2>/dev/null); then
  mark_not_proven samba "rendered Samba image is unavailable for source-share readback"
elif [[ "$SAMBA_IMAGE" = *[[:space:]]* ]]; then
  mark_not_proven samba "rendered Samba image ref contains whitespace"
elif open_samba_source; then
  read_source_share_name || :
fi

check_devbox_mount
check_samba_post
check_sftpgo_post

# Stop only services with an actual mismatch. NOT PROVEN alone never masquerades
# as a successful block or PASS. A stop failure is itself visible and nonzero.
BLOCKED_SERVICES= BLOCK_FAILED_SERVICES=
for service in samba sftpgo; do
  case " $MISMATCH_SERVICES " in
    *" $service "*)
      log "mismatch confirmed: stopping writer $service"
      if "${COMPOSE_CMD[@]}" stop "$service"; then
        append_service BLOCKED_SERVICES "$service"
      else
        err "failed to stop mismatched writer $service; writer block is NOT PROVEN"
        append_service BLOCK_FAILED_SERVICES "$service"
      fi
      ;;
  esac
done

if [ -n "$MISMATCH_SERVICES" ]; then
  [ -z "$BLOCKED_SERVICES" ] || echo "RESULT: FAIL — writer blocked: $BLOCKED_SERVICES"
  [ -z "$BLOCK_FAILED_SERVICES" ] || echo "RESULT: FAIL — writer block NOT PROVEN: $BLOCK_FAILED_SERVICES"
  [ -z "$NOT_PROVEN_SERVICES" ] || err "additional readback NOT PROVEN: $NOT_PROVEN_SERVICES"
  [ "$FAIL_WITHOUT_BLOCK" -eq 0 ] || err "additional failures that block no writer are listed above"
  exit 1
fi
if [ "$FAIL_WITHOUT_BLOCK" -ne 0 ]; then
  [ -z "$NOT_PROVEN_SERVICES" ] || err "additional readback NOT PROVEN: $NOT_PROVEN_SERVICES"
  echo "RESULT: FAIL"
  exit 1
fi
if [ -n "$NOT_PROVEN_SERVICES" ]; then
  echo "RESULT: NOT PROVEN — services: $NOT_PROVEN_SERVICES"
  exit 1
fi

echo "RESULT: PASS"
exit 0
