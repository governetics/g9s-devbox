#!/bin/bash
# g9s-devbox host-prep (P1 + P3 + P3V). Run ON THE HOST as root BEFORE `compose up`.
#
# Creates (idempotently) and verifies the persistent state tree with the
# agreed owners/modes (D-002 (a), D-003):
#
#   P3V (--with-vpn only, identity marker required):
#   DEVBOX_HOST_PATH/services/vpn/    root:root   0700   survives removal/redeploy,
#   │                                            never exported (services/ is outside
#   │                                            the export), no named volumes
#   │   ├── route-init/               root:root   0700
#   │   │   ├── original-default.json root:root   0600   written by route-init
#   │   │   └── readiness.json        root:root   0644   written by route-init
#   │   ├── manifests/                root:root   0700   the set, one bind mount for every
#   │   │   └── <profile-id>.yaml      root:root   0600   consumer; blind transfer (bundle.py)
#   │   └── <profile-id>/             root:root   0700   one per --vpn-profile
#   │       └── driver/               root:root   0700   mounted to its own sidecar only
#   │           └── <files>           root:root   0600   blind transfer (config, auth)
#
#
#   DEVBOX_HOST_PATH                  root:root   0755
#   ├── home/                         UID:GID     0750
#   ├── workspaces/                   UID:GID     0750
#   ├── system/                       root:root   0700
#   └── services/                     root:root   0700
#       ├── sftpgo/                   UID:GID     0750
#       │   ├── config/               UID:GID     0750
#       │   │   └── bootstrap.json    UID:GID     0640 (operator-provided)
#       │   └── state/                UID:GID     0700
#       └── samba/                    root:root   0700
#           ├── config/               root:root   0700
#           │   └── samba.yml         root:root   0600 (operator-provided)
#           └── state/                root:root   0700
#
# Hard limits of this script:
#   - never creates the identity marker (the container entrypoint owns it);
#   - never performs recursive chown/chmod and never deletes anything;
#   - refuses symlinks anywhere on the path, non-absolute paths, system
#     roots, and an unknown non-empty tree;
#   - tree inspection is fail-closed and newline-safe: a missing or failing
#     find(1), or an unexpected managed-layout entry, refuses BEFORE any
#     mutation (GNU find -printf is the Debian contract);
#   - with NO marker present, every existing top root (home/workspaces/
#     system/services) must be EMPTY. Only the five top roots are prepared;
#     the operator is then directed to start devbox, rerun host-prep after
#     the marker appears, and only afterwards start the file services;
#   - the marker is accepted only as a regular non-symlink root:root 0600
#     file; its schema/UID/GID must match the arguments;
#   - --uid/--gid and the marker uid/gid must be canonical decimals (no
#     leading zeros or padding): the marker stores the spelling verbatim and
#     every later comparison is a string comparison;
#   - with a marker, the six derived service directories are created with
#     their final owners/modes. An existing derived directory with the wrong
#     type/owner/mode, or a symlink, is a refusal without auto-correction.
#     Unknown entries at the managed services/ and services/<name>/ levels
#     are "unknown state"; application data below state/ is not scanned;
#   - config values are never read or printed. Existing config files are
#     accepted only with the exact type/owner/mode above; a missing config
#     produces NOT READY and exit 1 after directory preparation;
#   - writability is tested as the arbitrary numeric UID using setpriv. A
#     missing setpriv is a fail-closed refusal before any mutation. The SFTPGo
#     state probe starts inside that final directory before dropping identity,
#     because the separately proven host-side services/ traverse denial must
#     make the absolute host path inaccessible to dev. This models the direct
#     bind-mounted state directory without weakening the isolation probe.
#   - P3V: the name `vpn` is always tolerated under services/ (the bundle
#     survives the transition back to standalone) but services/vpn is CREATED
#     only by --with-vpn, only with the marker. Below it everything is strict:
#     root:root 0700 directories, only the names listed above, files of the
#     listed owner/mode and non-empty; anything else is "unknown state" and is
#     refused BEFORE any mutation. File contents are never read. A missing
#     manifests/<id>.yaml is NOT READY (deliver it with bundle.py, rerun).
#     The two route-init state files are verified when present; their absence
#     is normal before the first enable. --with-vpn --compose-dir --env-file
#     additionally installs and enables the paired-recreate systemd unit
#     (one unit per compose project); --vpn-revoke-paired disables it.
#   - without --with-vpn the P1 + P3 behaviour is unchanged.
#
# Usage: host-prep.sh --path /var/lib/devbox --uid 1000 --gid 1000
#                        [--with-vpn --vpn-profile <id>... [--compose-dir <dir>
#                         --env-file <file> [--compose-file <file>]... [--project <name>]
#                         [--health-timeout <sec>]] | --vpn-revoke-paired [--project <name>]]
# Exit codes: 0 prepared/verified for the current phase (with a marker this
# includes all P3 readiness files, and with --with-vpn the bundle files);
# 1 refused/not ready; 2 usage error.

set -uo pipefail

log()  { echo "host-prep: $*"; }
err()  { echo "host-prep: FATAL: $*" >&2; }
die()  { err "$*"; exit 1; }
usage(){ err "usage: $0 --path <absolute-dir> --uid <numeric> --gid <numeric>"; exit 2; }

SCHEMA_VERSION=1

# Canonical decimal form ^(0|[1-9][0-9]*)$. The marker stores the spelling
# verbatim and every later comparison is a string comparison, so "01000" must
# be refused here instead of being baked into the tree.
canonical_decimal() { # <value>
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    0|[1-9]*) return 0 ;;
    *) return 1 ;;
  esac
}
canonical_form_of() { # <digits-only value> without leading zeros
  local stripped=${1#"${1%%[!0]*}"}
  printf '%s' "${stripped:-0}"
}

vpn_profile_id_ok() { # <id>: ^[a-z][a-z0-9-]{1,31}$; 'route-init' is reserved by the layout
  local id=$1
  case "$id" in
    ''|route-init) return 1 ;;
    *[!abcdefghijklmnopqrstuvwxyz0123456789-]*) return 1 ;;
    [abcdefghijklmnopqrstuvwxyz]*) ;;
    *) return 1 ;;
  esac
  [ "${#id}" -ge 2 ] && [ "${#id}" -le 32 ]
}

vpn_path_ok() { # <path>: absolute, no whitespace, no shell-active characters (it is
  # rendered into a systemd unit and passed through `case`/`for` word lists)
  case "$1" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    *[!A-Za-z0-9_./-]*) return 1 ;;
  esac
  [ "$1" != / ] || return 1
  case "$1" in
    *//*) return 1 ;;
    */.|*/..|*/./*|*/../*) return 1 ;;
  esac
  return 0
}

# --------------------------------------------------------------------------
# Arguments.
# --------------------------------------------------------------------------
PATH_ARG= UID_ARG= GID_ARG=
WITH_VPN=0 VPN_IDS= COMPOSE_DIR= ENV_FILE= COMPOSE_FILES= PROJECT=g9s-devbox
HEALTH_TIMEOUT=300 REVOKE_PAIRED=0
vpn_opt() { # <opt> <value>: a --with-vpn-only option
  [ "$WITH_VPN" -eq 1 ] || die "$1 requires --with-vpn (got '$2')"
}
while [ $# -gt 0 ]; do
  case "$1" in
    --path) [ $# -ge 2 ] || usage; PATH_ARG=$2; shift 2 ;;
    --uid)  [ $# -ge 2 ] || usage; UID_ARG=$2;  shift 2 ;;
    --gid)  [ $# -ge 2 ] || usage; GID_ARG=$2;  shift 2 ;;
    --with-vpn) WITH_VPN=1; shift ;;
    --vpn-profile)
      [ $# -ge 2 ] || usage; vpn_opt "$1" "$2"; VPN_IDS="$VPN_IDS $2"; shift 2 ;;
    --compose-dir)
      [ $# -ge 2 ] || usage; vpn_opt "$1" "$2"; COMPOSE_DIR=$2; shift 2 ;;
    --env-file)
      [ $# -ge 2 ] || usage; vpn_opt "$1" "$2"; ENV_FILE=$2; shift 2 ;;
    --compose-file)
      [ $# -ge 2 ] || usage; vpn_opt "$1" "$2"; COMPOSE_FILES="$COMPOSE_FILES $2"; shift 2 ;;
    --project)
      [ $# -ge 2 ] || usage
      [ "$WITH_VPN" -eq 1 ] || [ "$REVOKE_PAIRED" -eq 1 ] || die "$1 requires --with-vpn or --vpn-revoke-paired (got '$2')"
      PROJECT=$2; shift 2 ;;
    --health-timeout)
      [ $# -ge 2 ] || usage; vpn_opt "$1" "$2"; HEALTH_TIMEOUT=$2; shift 2 ;;
    --vpn-revoke-paired) REVOKE_PAIRED=1; shift ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done
[ -n "$PATH_ARG" ] && [ -n "$UID_ARG" ] && [ -n "$GID_ARG" ] || usage

# P3V argument validation: everything that can be refused from the arguments
# alone is refused here, before the root/Linux checks and before any mutation.
VPN_UNIT_NAME=g9s-devbox-paired-$PROJECT.service
case "$PROJECT" in
  ''|*[!a-z0-9-]*) die "--project must match ^[a-z][a-z0-9-]*\$ (a systemd unit name is derived from it), got '$PROJECT'" ;;
esac
case "$PROJECT" in
  [a-z]*) ;;
  *) die "--project must start with a lowercase letter, got '$PROJECT'" ;;
esac
[ ${#PROJECT} -le 40 ] || die "--project is too long for a unit name (${#PROJECT} > 40), got '$PROJECT'"
if [ "$REVOKE_PAIRED" -eq 1 ]; then
  [ "$WITH_VPN" -eq 0 ] || die "--vpn-revoke-paired leaves with-vpn and cannot be combined with --with-vpn"
fi
VPN_IDS=${VPN_IDS# }
if [ "$WITH_VPN" -eq 1 ]; then
  [ -n "$VPN_IDS" ] || die "--with-vpn requires at least one --vpn-profile <id>"
  vpn_seen=
  for id in $VPN_IDS; do
    vpn_profile_id_ok "$id" || die "--vpn-profile '$id' must match ^[a-z][a-z0-9-]{1,31}\$ and must not be the reserved name 'route-init'"
    case " $vpn_seen " in *" $id "*) die "--vpn-profile '$id' is given more than once" ;; esac
    vpn_seen="$vpn_seen $id"
  done
  # Arming the node-reboot recovery needs the full set; a partial set is a usage
  # error. Without any of the three the tree is still prepared and a WARN names
  # the unarmed recovery.
  if [ -n "$COMPOSE_DIR" ] || [ -n "$ENV_FILE" ] || [ -n "$COMPOSE_FILES" ]; then
    [ -n "$COMPOSE_DIR" ] || die "--env-file/--compose-file given without --compose-dir: the paired-recreate unit needs all of them"
    [ -n "$ENV_FILE" ] || die "--compose-dir given without --env-file: the paired-recreate unit needs both"
    for p in "$COMPOSE_DIR" "$ENV_FILE"; do
      vpn_path_ok "$p" || die "path '$p' must be absolute and consist of A-Za-z0-9_./- only (it is rendered into a systemd unit); refusing"
    done
  fi
  [ -z "$COMPOSE_FILES" ] || COMPOSE_FILES=${COMPOSE_FILES# }
  case "$HEALTH_TIMEOUT" in
    ''|*[!0-9]*) die "--health-timeout must be numeric (seconds), got '$HEALTH_TIMEOUT'" ;;
  esac
  [ "$HEALTH_TIMEOUT" -ge 1 ] && [ "$HEALTH_TIMEOUT" -le 3600 ] || die "--health-timeout must be 1..3600 seconds, got '$HEALTH_TIMEOUT'"
fi
# The paired-recreate unit always names its compose file(s): the delivery
# default is the with-vpn variant, so a missing file is caught here, not at boot.
if [ -n "$COMPOSE_DIR" ] && [ -z "$COMPOSE_FILES" ]; then
  COMPOSE_FILES=deploy/compose.vpn.yml
fi
VPN_COMPOSE_FILE_ARGS=
for f in $COMPOSE_FILES; do
  case "$f" in
    /*) fpath=$f ;;
    *) fpath=$COMPOSE_DIR/$f ;;
  esac
  vpn_path_ok "$fpath" || die "compose file '$f' resolves to '$fpath', which must consist of A-Za-z0-9_./- only; refusing"
  # Absolute paths on purpose: the unit names them verbatim, and
  # vpn_check_unit_inputs looks them up as they stand.
  VPN_COMPOSE_FILE_ARGS="$VPN_COMPOSE_FILE_ARGS --compose-file $fpath"
done
VPN_COMPOSE_FILE_ARGS=${VPN_COMPOSE_FILE_ARGS# }
case "$UID_ARG" in ''|*[!0-9]*) die "--uid must be numeric, got '$UID_ARG'";; esac
case "$GID_ARG" in ''|*[!0-9]*) die "--gid must be numeric, got '$GID_ARG'";; esac
[ "$UID_ARG" -ge 1 ] || die "--uid must be >= 1 (dev is non-root)"
[ "$GID_ARG" -ge 1 ] || die "--gid must be >= 1"
canonical_decimal "$UID_ARG" || die "--uid '$UID_ARG' is not a canonical decimal; write $(canonical_form_of "$UID_ARG")"
canonical_decimal "$GID_ARG" || die "--gid '$GID_ARG' is not a canonical decimal; write $(canonical_form_of "$GID_ARG")"

# --------------------------------------------------------------------------
# Environment and path safety.
# --------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo $0 ...)"
[ "$(uname -s)" = "Linux" ] || die "host-prep proves ownership only on Linux; refusing to run on $(uname -s) (macOS/Docker Desktop results do not count, implementation-plan P1)"
command -v find > /dev/null 2>&1 || die "find(1) not found; tree-state verification is impossible (fail-closed refusal)"

case "$PATH_ARG" in
  /*) ;;
  *) die "path must be absolute, got '$PATH_ARG'" ;;
esac

# Reject '.', '..' and '//' components without relying on realpath.
normalized=/
rest=${PATH_ARG#/}
while :; do
  component=${rest%%/*}
  if [ "$rest" = "$component" ]; then rest=; else rest=${rest#*/}; fi
  case "$component" in
    ''|.|..) die "path '$PATH_ARG' contains an empty/'.'/'..' component" ;;
  esac
  normalized=$normalized$component
  [ -n "$rest" ] || break
  normalized=$normalized/
done

# Depth: at least /parent/name; the exact critical roots are refused.
case "$normalized" in
  /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/var/log)
    die "refusing to operate on system root '$normalized'" ;;
esac

# No symlinks anywhere along the existing prefix of the path.
probe=$normalized
while [ "$probe" != / ]; do
  if [ -L "$probe" ]; then die "'$probe' is a symlink; symlinks on the state path are refused"; fi
  if [ -e "$probe" ]; then
    [ -d "$probe" ] || die "'$probe' exists and is not a directory"
    break # deepest existing ancestor; parents above are real dirs by walk
  fi
  probe=$(dirname "$probe") || die "dirname failed while walking '$PATH_ARG' for symlinks; refusing"
done
# Re-walk for full coverage (the loop above stops at the deepest existing
# ancestor; ancestors above it are checked here).
probe=$(dirname "$normalized") || die "dirname failed while walking '$PATH_ARG' for symlinks; refusing"
while [ "$probe" != / ]; do
  [ -L "$probe" ] && die "'$probe' is a symlink; symlinks on the state path are refused"
  probe=$(dirname "$probe") || die "dirname failed while walking '$PATH_ARG' for symlinks; refusing"
done

ROOT=$normalized
log "target root: $ROOT (uid/gid $UID_ARG/$GID_ARG)"

# --------------------------------------------------------------------------
# Unknown top-level state check (before creating anything). Fail-closed and
# newline-safe: entry names never feed shell parsing.
# --------------------------------------------------------------------------
if [ -d "$ROOT" ]; then
  top_rc=0
  top_mark=$(find "$ROOT" -mindepth 1 -maxdepth 1 \
               ! -name home ! -name workspaces ! -name system \
               ! -name services ! -name lost+found \
               -printf 'unexpected-entry\n' -quit) || top_rc=$?
  [ "$top_rc" -eq 0 ] || die "find failed under '$ROOT' (rc=$top_rc); cannot verify tree state; refusing before any mutation"
  if [ "$top_mark" = "unexpected-entry" ]; then
    die "unknown non-empty state: an entry other than home/workspaces/system/services/lost+found exists under $ROOT; refusing (adoption is an explicit operator decision)"
  fi
elif [ -e "$ROOT" ] || [ -L "$ROOT" ]; then
  die "'$ROOT' exists and is not a directory"
fi

# --------------------------------------------------------------------------
# State analysis, all read-only: marker read-back (never created here) and,
# when NO marker exists, nested-emptiness verification of the four top roots.
# Any refusal here happens BEFORE the mutation section below.
# --------------------------------------------------------------------------
HAVE_MARKER=0
MARKER=$ROOT/system/identity
if [ -e "$MARKER" ] || [ -L "$MARKER" ]; then
  HAVE_MARKER=1
  [ ! -L "$MARKER" ] || die "marker '$MARKER' is a symlink; refusing"
  [ -f "$MARKER" ] || die "marker '$MARKER' is not a regular file; refusing"
  marker_stat=$(stat -c '%u %g %a' "$MARKER") || die "cannot stat marker '$MARKER'; refusing"
  [ "$marker_stat" = "0 0 600" ] || die "marker '$MARKER' has owner/mode '$marker_stat', expected '0 0 600' (damaged marker); refusing"
  m_schema= m_uid= m_gid=
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    case "$line" in
      schema=*|uid=*|gid=*) ;;
      *) die "marker 'system/identity' has unknown content '$line'" ;;
    esac
    key=${line%%=*}; value=${line#*=}
    case "$value" in ''|*[!0-9]*) die "marker 'system/identity' has non-numeric value '$line'" ;; esac
    case "$key" in
      schema) [ -z "$m_schema" ] || die "marker has duplicate key '$key'"; m_schema=$value ;;
      uid)    [ -z "$m_uid" ]    || die "marker has duplicate key '$key'"; m_uid=$value ;;
      gid)    [ -z "$m_gid" ]    || die "marker has duplicate key '$key'"; m_gid=$value ;;
    esac
  done < "$MARKER"
  [ -n "$m_schema" ] && [ -n "$m_uid" ] && [ -n "$m_gid" ] || die "marker 'system/identity' is missing schema/uid/gid"
  [ "$m_schema" = "$SCHEMA_VERSION" ] || die "marker schema $m_schema != supported $SCHEMA_VERSION (explicit migration required)"
  canonical_decimal "$m_uid" || die "marker 'system/identity' uid '$m_uid' is not a canonical decimal; write $(canonical_form_of "$m_uid")"
  canonical_decimal "$m_gid" || die "marker 'system/identity' gid '$m_gid' is not a canonical decimal; write $(canonical_form_of "$m_gid")"
  [ "$m_uid" = "$UID_ARG" ] || die "marker uid $m_uid != --uid $UID_ARG (explicit migration required)"
  [ "$m_gid" = "$GID_ARG" ] || die "marker gid $m_gid != --gid $GID_ARG (explicit migration required)"
  log "identity marker verified: schema $m_schema, uid/gid $m_uid/$m_gid"
else
  log "no identity marker (empty first boot will create it inside the container)"
  # Without a marker this tree is unknown: bootstrap may only happen on a
  # fully prepared EMPTY tree. Every EXISTING top root must be empty.
  for d in home workspaces system services; do
    dir=$ROOT/$d
    [ ! -L "$dir" ] || die "'$dir' is a symlink; refusing before any mutation"
    [ -e "$dir" ] || continue
    [ -d "$dir" ] || die "'$dir' exists and is not a directory; refusing"
    nested_rc=0
    nested_mark=$(find "$dir" -mindepth 1 -printf 'nested-content\n' -quit) || nested_rc=$?
    [ "$nested_rc" -eq 0 ] || die "find failed under '$dir' (rc=$nested_rc); cannot verify emptiness; refusing before any mutation"
    if [ "$nested_mark" = "nested-content" ]; then
      die "unknown non-empty state: '$dir' is not empty (nested content, dotfiles included) and no identity marker exists; refusing before any mutation (adoption is an explicit operator decision)"
    fi
  done
fi

# --------------------------------------------------------------------------
# Strict P3 derived-layout helpers. Existing derived directories are never
# corrected: damage is named and refused instead.
# --------------------------------------------------------------------------
check_existing_derived_dir() { # <dir> <owner-uid> <owner-gid> <mode>
  local dir=$1 ouid=$2 ogid=$3 mode=$4 actual expected
  [ ! -L "$dir" ] || die "derived directory '$dir' is a symlink; expected a real directory with owner/mode '$ouid $ogid $mode'; refusing"
  [ -e "$dir" ] || return 0
  [ -d "$dir" ] || die "derived path '$dir' exists but is not a directory; expected directory owner/mode '$ouid $ogid $mode'; refusing"
  actual=$(stat -c '%u %g %a' "$dir") || die "cannot stat derived directory '$dir'; refusing"
  expected="$ouid $ogid $mode"
  [ "$actual" = "$expected" ] || die "derived directory '$dir' has actual owner/mode '$actual', expected '$expected'; refusing without automatic correction"
}

ensure_derived_dir() { # <dir> <owner-uid> <owner-gid> <mode>
  local dir=$1 ouid=$2 ogid=$3 mode=$4 actual expected
  if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
    mkdir "$dir" || die "cannot create derived directory $dir"
    chown "$ouid:$ogid" "$dir" || die "chown failed on $dir"
    chmod "$mode" "$dir" || die "chmod failed on $dir"
    actual=$(stat -c '%u %g %a' "$dir") || die "cannot verify newly created derived directory '$dir'"
    expected="$ouid $ogid $mode"
    [ "$actual" = "$expected" ] || die "new derived directory '$dir' has actual owner/mode '$actual', expected '$expected'"
    log "created $dir ($ouid:$ogid $mode)"
    return 0
  fi
  check_existing_derived_dir "$dir" "$ouid" "$ogid" "$mode"
  log "ok $dir ($ouid:$ogid $mode)"
}

validate_ready_file() { # <file> <owner-uid> <owner-gid> <mode>
  local file=$1 ouid=$2 ogid=$3 mode=$4 actual expected
  [ ! -L "$file" ] || die "readiness file '$file' is a symlink; expected regular non-symlink file with owner/mode '$ouid $ogid $mode'; refusing"
  [ -e "$file" ] || return 0
  [ -f "$file" ] || die "readiness path '$file' exists but is not a regular file; expected regular file owner/mode '$ouid $ogid $mode'; refusing"
  actual=$(stat -c '%u %g %a' "$file") || die "cannot stat readiness file '$file'; refusing"
  expected="$ouid $ogid $mode"
  [ "$actual" = "$expected" ] || die "readiness file '$file' has actual owner/mode '$actual', expected '$expected'; refusing (contents were not read)"
}

READY=1
report_ready_file() { # <file> <owner-uid> <owner-gid> <mode> <label>
  local file=$1 ouid=$2 ogid=$3 mode=$4 label=$5
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then
    log "NOT READY: missing $file ($label)"
    READY=0
    return 0
  fi
  validate_ready_file "$file" "$ouid" "$ogid" "$mode"
  log "READY: $file ($label; regular non-symlink $ouid:$ogid $mode; contents not read)"
}

# --------------------------------------------------------------------------
# P3V helpers: the strict root-only bundle tree below services/vpn (--with-vpn).
# Every path is built from a local variable on purpose: the P3 contract pins
# the exact set of "$ROOT/..." owner/mode calls, and the bundle tree has its
# own. File contents are never read; names, types, owners and modes only.
# --------------------------------------------------------------------------
vpn_unknown_entry() { # <dir> <allowed names, space-separated> <label>
  local dir=$1 allowed=$2 label=$3 name excl= rc=0 mark
  [ -d "$dir" ] && [ ! -L "$dir" ] || return 0
  for name in $allowed; do excl="$excl ! -name $name"; done
  mark=$(find "$dir" -mindepth 1 -maxdepth 1 $excl -printf 'unexpected-entry\n' -quit) || rc=$?
  [ "$rc" -eq 0 ] || die "find failed under '$dir' (rc=$rc); cannot verify the bundle layout ($label); refusing before any mutation"
  [ "$mark" != "unexpected-entry" ] || die "unknown state: an entry other than $allowed exists under $dir ($label); refusing before any mutation"
}

vpn_nonempty() { # <file>: an existing bundle file must be non-empty
  [ -e "$1" ] || return 0
  [ -s "$1" ] || die "bundle file '$1' is empty; expected a non-empty root-owned file; refusing (contents were not read)"
}

vpn_driver_files() { # <driver dir>: only plain non-symlink root:root 0600 non-empty files
  local dir=$1 rc=0 mark list f
  # Anything that is not a regular file, or a regular file whose name carries a
  # character outside [A-Za-z0-9._-], is unknown state. The name class also
  # makes the line-wise walk below safe (no newline can hide in a name).
  mark=$(find "$dir" -mindepth 1 -maxdepth 1 \( ! -type f -o -name '*[!A-Za-z0-9._-]*' \) \
           -printf 'unexpected-entry\n' -quit) || rc=$?
  [ "$rc" -eq 0 ] || die "find failed under '$dir' (rc=$rc); cannot verify the driver directory; refusing before any mutation"
  [ "$mark" != "unexpected-entry" ] || die "unknown state: an entry that is not a plain [A-Za-z0-9._-] file exists under $dir (driver files are plain root:root 0600 files); refusing before any mutation"
  list=$(find "$dir" -mindepth 1 -maxdepth 1 -type f) || rc=$?
  [ "$rc" -eq 0 ] || die "find failed under '$dir' (rc=$rc); cannot list the driver files; refusing before any mutation"
  [ -n "$list" ] || return 0
  while IFS= read -r f; do
    validate_ready_file "$f" 0 0 600
    vpn_nonempty "$f"
    log "ok $f (0:0 600; contents not read)"
  done <<< "$list"
}

vpn_manifest_names() { # the allowed names of manifests/: "<id>.yaml" for every requested id
  local id names=
  for id in $VPN_IDS; do names="$names $id.yaml"; done
  printf '%s' "${names# }"
}

vpn_check_tree() { # read-only: every observable refusal of an EXISTING bundle tree
  local dir=$ROOT/services/vpn id
  [ -e "$dir" ] || [ -L "$dir" ] || return 0
  check_existing_derived_dir "$dir" 0 0 700
  # The manifest set: one directory, only the requested <id>.yaml files.
  if [ -e "$dir/manifests" ] || [ -L "$dir/manifests" ]; then
    check_existing_derived_dir "$dir/manifests" 0 0 700
    vpn_unknown_entry "$dir/manifests" "$(vpn_manifest_names)" "manifest set"
    for id in $VPN_IDS; do
      validate_ready_file "$dir/manifests/$id.yaml" 0 0 600
      vpn_nonempty "$dir/manifests/$id.yaml"
    done
  fi
  if [ -e "$dir/route-init" ] || [ -L "$dir/route-init" ]; then
    check_existing_derived_dir "$dir/route-init" 0 0 700
    vpn_unknown_entry "$dir/route-init" "original-default.json readiness.json" "route-init state"
    validate_ready_file "$dir/route-init/original-default.json" 0 0 600
    validate_ready_file "$dir/route-init/readiness.json"        0 0 644
    vpn_nonempty "$dir/route-init/original-default.json"
    vpn_nonempty "$dir/route-init/readiness.json"
  fi
  for id in $VPN_IDS; do
    if [ -e "$dir/$id" ] || [ -L "$dir/$id" ]; then
      check_existing_derived_dir "$dir/$id" 0 0 700
      vpn_unknown_entry "$dir/$id" "driver" "profile $id"
      if [ -e "$dir/$id/driver" ] || [ -L "$dir/$id/driver" ]; then
        check_existing_derived_dir "$dir/$id/driver" 0 0 700
        vpn_driver_files "$dir/$id/driver"
      fi
    fi
  done
  # The bundle root: route-init, manifests and the requested ids only.
  vpn_unknown_entry "$dir" "route-init manifests $VPN_IDS" "bundle root"
}

vpn_prepare_tree() { # idempotent create/verify of the bundle tree
  local dir=$ROOT/services/vpn id
  ensure_derived_dir "$dir" 0 0 700
  ensure_derived_dir "$dir/route-init" 0 0 700
  ensure_derived_dir "$dir/manifests" 0 0 700
  for id in $VPN_IDS; do
    ensure_derived_dir "$dir/$id" 0 0 700
    ensure_derived_dir "$dir/$id/driver" 0 0 700
  done
}

vpn_report_ready() { # a missing manifest is NOT READY until the blind transfer delivered it
  local dir=$ROOT/services/vpn id
  for id in $VPN_IDS; do
    report_ready_file "$dir/manifests/$id.yaml" 0 0 600 "VPN profile manifest of the set, slot manifest of bundle.py"
  done
}

vpn_check_unit_inputs() { # read-only: everything the paired-recreate unit needs must exist
  local p
  [ -n "$COMPOSE_DIR" ] || return 0
  [ -d "$COMPOSE_DIR" ] && [ ! -L "$COMPOSE_DIR" ] || die "--compose-dir '$COMPOSE_DIR' must be an existing real directory; refusing before any mutation"
  [ -f "$COMPOSE_DIR/deploy/vpn/paired-recreate.sh" ] || die "paired-recreate script is missing: '$COMPOSE_DIR/deploy/vpn/paired-recreate.sh'; refusing before any mutation"
  [ -f "$COMPOSE_DIR/deploy/vpn/systemd/g9s-devbox-paired.service" ] || die "unit template is missing: '$COMPOSE_DIR/deploy/vpn/systemd/g9s-devbox-paired.service'; refusing before any mutation"
  [ -f "$ENV_FILE" ] && [ ! -L "$ENV_FILE" ] || die "--env-file '$ENV_FILE' must be an existing regular file (its contents are never read here); refusing before any mutation"
  for p in $VPN_COMPOSE_FILE_ARGS; do
    [ "$p" = --compose-file ] && continue
    [ -f "$p" ] && [ ! -L "$p" ] || die "compose file '$p' is missing; refusing before any mutation"
  done
  [ -d /run/systemd/system ] || die "systemd is not running on this host (/run/systemd/system is absent); the paired-recreate unit cannot be installed; refusing before any mutation"
  command -v systemctl > /dev/null 2>&1 || die "systemctl not found; the paired-recreate unit cannot be enabled; refusing before any mutation"
}

vpn_render_unit() { # <template>: the unit text on stdout, placeholders substituted
  local template=$1 line
  [ -f "$template" ] || { err "unit template '$template' is missing"; exit 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line//'__PROJECT__'/$PROJECT}
    line=${line//'__COMPOSE_DIR__'/$COMPOSE_DIR}
    line=${line//'__ENV_FILE__'/$ENV_FILE}
    line=${line//'__COMPOSE_FILES__'/$VPN_COMPOSE_FILE_ARGS}
    line=${line//'__HEALTH_TIMEOUT__'/$HEALTH_TIMEOUT}
    line=${line//'__TIMEOUT_START_SEC__'/$((HEALTH_TIMEOUT + 120))}
    printf '%s\n' "$line"
  done < "$template"
  return 0
}

vpn_install_paired_unit() { # install (unchanged content is left alone), reload, enable
  local template=$COMPOSE_DIR/deploy/vpn/systemd/g9s-devbox-paired.service
  local path=/etc/systemd/system/$VPN_UNIT_NAME rendered= current= tmp=
  rendered=$(vpn_render_unit "$template") || die "cannot render the paired-recreate unit from '$template'"
  case "$rendered" in
    *__[A-Z]*__*|*__[A-Z_]__*) die "rendered unit still carries a placeholder; template '$template' and the substitution list disagree; nothing was installed" ;;
  esac
  if [ -f "$path" ]; then
    current=$(<"$path") || die "cannot read the existing unit '$path'"
    if [ "$current" = "$rendered" ]; then
      log "ok $path (unchanged)"
    else
      tmp=$(mktemp /etc/systemd/system/.g9s-devbox-paired.XXXXXX) || die "mktemp failed in /etc/systemd/system; the unit was not changed"
      printf '%s\n' "$rendered" > "$tmp" || die "cannot write the rendered unit '$tmp'"
      chown 0:0 "$tmp" || die "chown failed on $tmp"
      chmod 0644 "$tmp" || die "chmod failed on $tmp"
      mv -f "$tmp" "$path" || die "cannot move the rendered unit into place at $path"
      log "updated $path"
    fi
  else
    [ ! -L "$path" ] || die "'$path' is a symlink; refusing to replace it"
    tmp=$(mktemp /etc/systemd/system/.g9s-devbox-paired.XXXXXX) || die "mktemp failed in /etc/systemd/system; the unit was not installed"
    printf '%s\n' "$rendered" > "$tmp" || die "cannot write the rendered unit '$tmp'"
    chown 0:0 "$tmp" || die "chown failed on $tmp"
    chmod 0644 "$tmp" || die "chmod failed on $tmp"
    mv -f "$tmp" "$path" || die "cannot move the rendered unit into place at $path"
    log "created $path"
  fi
  systemctl daemon-reload || die "systemctl daemon-reload failed; the unit file is in place but not loaded"
  systemctl enable "$VPN_UNIT_NAME" || die "systemctl enable $VPN_UNIT_NAME failed; the node-reboot recovery is NOT armed"
  log "ok paired-recreate unit $VPN_UNIT_NAME enabled (node reboot -> paired recreate of devbox and route-init)"
}

vpn_revoke_paired_unit() { # the leave-with-vpn action: disable, never delete
  local path=/etc/systemd/system/$VPN_UNIT_NAME
  command -v systemctl > /dev/null 2>&1 || die "systemctl not found; $VPN_UNIT_NAME cannot be disabled"
  if [ ! -e "$path" ]; then
    log "ok no paired-recreate unit file at $path; nothing to disable"
    return 0
  fi
  systemctl disable "$VPN_UNIT_NAME" || die "systemctl disable $VPN_UNIT_NAME failed; the unit would still run at the next boot"
  log "ok disabled $VPN_UNIT_NAME; the unit file $path is left in place (host-prep never deletes anything): remove it by hand when decommissioning"
}

# --------------------------------------------------------------------------
# With a marker, prove every currently observable P3 refusal before the first
# create/chown/chmod of this run. Missing config files are NOT READY, not a
# reason to skip directory preparation.
# --------------------------------------------------------------------------
if [ "$HAVE_MARKER" -eq 1 ]; then
  command -v setpriv > /dev/null 2>&1 || die "setpriv not found; arbitrary-UID writability and traverse-denial cannot be proven; refusing before any mutation"

  if [ -e "$ROOT/services" ] || [ -L "$ROOT/services" ]; then
    [ ! -L "$ROOT/services" ] || die "'$ROOT/services' is a symlink; refusing before any mutation"
    [ -d "$ROOT/services" ] || die "'$ROOT/services' exists and is not a directory; refusing before any mutation"
    services_rc=0
    services_mark=$(find "$ROOT/services" -mindepth 1 -maxdepth 1 \
                      ! -name sftpgo ! -name samba ! -name vpn \
                      -printf 'unexpected-entry\n' -quit) || services_rc=$?
    [ "$services_rc" -eq 0 ] || die "find failed under '$ROOT/services' (rc=$services_rc); cannot verify managed service layout; refusing before any mutation"
    if [ "$services_mark" = "unexpected-entry" ]; then
      die "unknown state: an entry other than sftpgo/samba exists under $ROOT/services (the only further tolerated name is vpn, and only as a directory); refusing before any mutation"
    fi
    # P3V: the bundle directory is tolerated in every mode (it survives the
    # transition back to standalone) but only ever as a real directory.
    [ ! -L "$ROOT/services/vpn" ] || die "'$ROOT/services/vpn' is a symlink; refusing before any mutation"
    if [ -e "$ROOT/services/vpn" ]; then
      [ -d "$ROOT/services/vpn" ] || die "'$ROOT/services/vpn' exists and is not a directory; refusing before any mutation"
    fi

    for service_name in sftpgo samba; do
      service_dir=$ROOT/services/$service_name
      if [ -d "$service_dir" ] && [ ! -L "$service_dir" ]; then
        services_rc=0
        services_mark=$(find "$service_dir" -mindepth 1 -maxdepth 1 \
                          ! -name config ! -name state \
                          -printf 'unexpected-entry\n' -quit) || services_rc=$?
        [ "$services_rc" -eq 0 ] || die "find failed under '$service_dir' (rc=$services_rc); cannot verify managed service layout; refusing before any mutation"
        if [ "$services_mark" = "unexpected-entry" ]; then
          die "unknown state: an entry other than config/state exists under $service_dir; refusing before any mutation"
        fi
      fi
    done
  fi

  check_existing_derived_dir "$ROOT/services/sftpgo"        "$UID_ARG" "$GID_ARG" 750
  check_existing_derived_dir "$ROOT/services/sftpgo/config" "$UID_ARG" "$GID_ARG" 750
  check_existing_derived_dir "$ROOT/services/sftpgo/state"  "$UID_ARG" "$GID_ARG" 700
  check_existing_derived_dir "$ROOT/services/samba"         0          0          700
  check_existing_derived_dir "$ROOT/services/samba/config"  0          0          700
  check_existing_derived_dir "$ROOT/services/samba/state"   0          0          700

  # Existing malformed readiness files refuse before any mutation. Values are
  # deliberately never opened.
  validate_ready_file "$ROOT/services/samba/config/samba.yml"       0          0          600
  validate_ready_file "$ROOT/services/sftpgo/config/bootstrap.json" "$UID_ARG" "$GID_ARG" 640

  # P3V (--with-vpn): the bundle tree and the inputs of the paired-recreate
  # unit are proven with the same discipline — read-only, before any mutation.
  if [ "$WITH_VPN" -eq 1 ]; then
    vpn_check_tree
    vpn_check_unit_inputs
  fi
fi

# --------------------------------------------------------------------------
# Idempotent create/verify of the five top roots. These corrections preserve
# the P1 contract and are non-recursive; derived P3 directories are strict.
# --------------------------------------------------------------------------
ensure_dir() { # ensure_dir <dir> <owner-uid> <owner-gid> <mode>
  local dir=$1 ouid=$2 ogid=$3 mode=$4 actual
  if [ ! -d "$dir" ]; then
    [ ! -e "$dir" ] || die "'$dir' exists and is not a directory"
    [ ! -L "$dir" ] || die "'$dir' is a symlink"
    mkdir "$dir" || die "cannot create $dir"
    chown "$ouid:$ogid" "$dir" || die "chown failed on $dir"
    chmod "$mode" "$dir" || die "chmod failed on $dir"
    log "created $dir ($ouid:$ogid $mode)"
    return
  fi
  [ -L "$dir" ] && die "'$dir' is a symlink"
  actual=$(stat -c '%u %g %a' "$dir") || die "cannot stat '$dir'; refusing"
  if [ "$actual" != "$ouid $ogid $mode" ]; then
    chown "$ouid:$ogid" "$dir" || die "chown failed on $dir"
    chmod "$mode" "$dir" || die "chmod failed on $dir"
    log "adjusted $dir: '$actual' -> '$ouid $ogid $mode' (non-recursive)"
  else
    log "ok $dir ($ouid:$ogid $mode)"
  fi
}

ensure_dir "$ROOT"                 0      0      755
ensure_dir "$ROOT/home"            "$UID_ARG" "$GID_ARG" 750
ensure_dir "$ROOT/workspaces"      "$UID_ARG" "$GID_ARG" 750
ensure_dir "$ROOT/system"          0      0      700
ensure_dir "$ROOT/services"        0      0      700

if [ "$HAVE_MARKER" -eq 0 ]; then
  log "top roots prepared for the first devbox boot; P3 readiness is deferred until the identity marker exists"
  log "two-phase first install: 1) start devbox only; 2) rerun host-prep with the same arguments; 3) start sftpgo and samba only after the second run reports READY"
  exit 0
fi

ensure_derived_dir "$ROOT/services/sftpgo"        "$UID_ARG" "$GID_ARG" 750
ensure_derived_dir "$ROOT/services/sftpgo/config" "$UID_ARG" "$GID_ARG" 750
ensure_derived_dir "$ROOT/services/sftpgo/state"  "$UID_ARG" "$GID_ARG" 700
ensure_derived_dir "$ROOT/services/samba"         0          0          700
ensure_derived_dir "$ROOT/services/samba/config"  0          0          700
ensure_derived_dir "$ROOT/services/samba/state"   0          0          700

# P3V: leaving with-vpn disables the paired-recreate unit (explicit action).
if [ "$REVOKE_PAIRED" -eq 1 ]; then
  vpn_revoke_paired_unit
fi

# P3V: the bundle tree, only with --with-vpn and the marker.
if [ "$WITH_VPN" -eq 1 ]; then
  vpn_prepare_tree
  if [ -z "$COMPOSE_DIR" ]; then
    log "WARN paired-recreate unit NOT installed (--compose-dir/--env-file absent): automatic recovery after a node reboot is not armed; rerun with both to arm it"
  fi
fi

# Direct host paths are used for home/workspaces. For SFTPGo state, root enters
# the final directory first; the unprivileged probe then checks that inode as
# ".". An absolute-path probe would be guaranteed to fail at services/ 0700 and
# would test traversal rather than writability of the bind-mounted directory.
setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w "$ROOT/home" || die "writability probe failed: uid/gid $UID_ARG/$GID_ARG cannot write '$ROOT/home'"
log "ok writability: $ROOT/home is writable by $UID_ARG:$GID_ARG"
setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w "$ROOT/workspaces" || die "writability probe failed: uid/gid $UID_ARG/$GID_ARG cannot write '$ROOT/workspaces'"
log "ok writability: $ROOT/workspaces is writable by $UID_ARG:$GID_ARG"
(
  cd "$ROOT/services/sftpgo/state" || exit 125
  setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w .
) || die "writability probe failed: uid/gid $UID_ARG/$GID_ARG cannot write the SFTPGo state directory '$ROOT/services/sftpgo/state' (final-inode probe)"
log "ok writability: SFTPGo state directory is writable by $UID_ARG:$GID_ARG (final-inode probe)"

traverse_rc=0
setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -x "$ROOT/services" || traverse_rc=$?
if [ "$traverse_rc" -eq 0 ]; then
  die "isolation probe failed: uid/gid $UID_ARG/$GID_ARG CAN traverse '$ROOT/services'; expected denied"
fi
[ "$traverse_rc" -eq 1 ] || die "isolation probe under '$ROOT/services' did not prove denied: setpriv/test rc=$traverse_rc (expected test rc=1)"
log "ok isolation: uid/gid $UID_ARG/$GID_ARG is denied traverse on $ROOT/services (test rc=1)"

report_ready_file "$ROOT/services/samba/config/samba.yml"       0          0          600 "Samba native config"
report_ready_file "$ROOT/services/sftpgo/config/bootstrap.json" "$UID_ARG" "$GID_ARG" 640 "SFTPGo bootstrap"

# P3V: the bundle files of every requested profile.
if [ "$WITH_VPN" -eq 1 ]; then
  vpn_report_ready
fi

if [ "$READY" -ne 1 ]; then
  err "P3 NOT READY: install the missing operator-owned config file(s) with the required owner/mode, then rerun host-prep; file services must not be started yet"
  if [ "$WITH_VPN" -eq 1 ]; then
    err "with-vpn: the bundle directories are prepared; deliver every missing file with bundle.py push (expect MATCH), then rerun host-prep with the same arguments"
  fi
  exit 1
fi

# P3V: arm the node-reboot recovery once everything is ready (B-M9).
if [ "$WITH_VPN" -eq 1 ] && [ -n "$COMPOSE_DIR" ]; then
  vpn_install_paired_unit
fi

log "done. P3 prepared and ready; config values were not read. Next: run p3-uid-preflight.sh pre-up, then start sftpgo and samba"
if [ "$WITH_VPN" -eq 1 ]; then
  log "with-vpn: bundle tree ready for profile(s): $VPN_IDS. Next: validate.py --bundle-root, profiles.py --check, render.py --check, then compose up (paired procedure)"
fi
exit 0
