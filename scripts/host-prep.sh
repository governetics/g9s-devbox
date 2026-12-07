#!/bin/bash
# g9s-devbox host-prep (P1 + P3). Run ON THE HOST as root BEFORE `compose up`.
#
# Creates (idempotently) and verifies the persistent state tree with the
# agreed owners/modes (D-002 (a), D-003):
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
#
# Usage: host-prep.sh --path /var/lib/devbox --uid 1000 --gid 1000
# Exit codes: 0 prepared/verified for the current phase (with a marker this
# includes all P3 readiness files); 1 refused/not ready; 2 usage error.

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

# --------------------------------------------------------------------------
# Arguments.
# --------------------------------------------------------------------------
PATH_ARG= UID_ARG= GID_ARG=
while [ $# -gt 0 ]; do
  case "$1" in
    --path) [ $# -ge 2 ] || usage; PATH_ARG=$2; shift 2 ;;
    --uid)  [ $# -ge 2 ] || usage; UID_ARG=$2;  shift 2 ;;
    --gid)  [ $# -ge 2 ] || usage; GID_ARG=$2;  shift 2 ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done
[ -n "$PATH_ARG" ] && [ -n "$UID_ARG" ] && [ -n "$GID_ARG" ] || usage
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
                      ! -name sftpgo ! -name samba \
                      -printf 'unexpected-entry\n' -quit) || services_rc=$?
    [ "$services_rc" -eq 0 ] || die "find failed under '$ROOT/services' (rc=$services_rc); cannot verify managed service layout; refusing before any mutation"
    if [ "$services_mark" = "unexpected-entry" ]; then
      die "unknown state: an entry other than sftpgo/samba exists under $ROOT/services; refusing before any mutation"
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

if [ "$READY" -ne 1 ]; then
  err "P3 NOT READY: install the missing operator-owned config file(s) with the required owner/mode, then rerun host-prep; file services must not be started yet"
  exit 1
fi

log "done. P3 prepared and ready; config values were not read. Next: run p3-uid-preflight.sh pre-up, then start sftpgo and samba"
exit 0
