#!/usr/bin/env bash
# copy_repo.sh — copy a git repository as-is to a devbox node over rsync/ssh,
# or to a local directory (rehearsals and checks: the same logic without ssh).
# Dry-run by default; nothing is written to the target without --go.
#
# Must run on the source machine with BSD/GNU-common flags only (bash 3.2 ok).
# (env REPO_MIGRATION_SSH replaces the ssh command: rehearsals on the local machine)
# Exit codes: 0 = ok; 1 = refused or failed precondition (STOP); 2 = usage;
# 3 = not used here. Every failure prints a RESULT line — no silent exits.

set -eu

PROG=copy_repo.sh

usage() {
  cat >&2 <<EOF
usage: $PROG --src DIR --dest TARGET [--worktree SRC_PATH=REL_PATH]...
                  [--resume] [--go] [--exclude /dir/]... [--ssh "SSH OPTIONS"]
  --exclude /dir/  a directory of the copied trees that will not travel: named from their
                   root, no wildcards (the same value for repo_inventory.py --exclude);
                   a directory with tracked files is refused
  TARGET:  [user@]host:/abs/path   — on a node over ssh
           /abs/path               — local directory (rehearsals and checks)
EOF
  [ -n "${1:-}" ] && echo "ERROR: $*" >&2
  exit 2
}

log() { echo "STEP $*"; }
stop() { echo "RESULT: STOPPED: $*"; exit 1; }
fail() { echo "RESULT: FAILED: $*"; exit 1; }

SRC=
DEST=
RESUME=0
GO=0
SSHOPTS=
WT_ARGS=()
EXCLUDES=()

while [ $# -gt 0 ]; do
  case "$1" in
    --src) [ $# -ge 2 ] || usage "--src needs a value"; SRC=$2; shift 2 ;;
    --dest) [ $# -ge 2 ] || usage "--dest needs a value"; DEST=$2; shift 2 ;;
    --worktree) [ $# -ge 2 ] || usage "--worktree needs SRC_PATH=REL_PATH"; WT_ARGS+=("$2"); shift 2 ;;
    --resume) RESUME=1; shift ;;
    --go) GO=1; shift ;;
    --exclude) [ $# -ge 2 ] || usage "--exclude needs a value"; EXCLUDES+=("$2"); shift 2 ;;
    --ssh) [ $# -ge 2 ] || usage "--ssh needs a value"; SSHOPTS=$2; shift 2 ;;
    *) usage "unknown argument: $1" ;;
  esac
done

[ -n "$SRC" ] || usage "--src is required"
[ -n "$DEST" ] || usage "--dest is required"

# --- local preconditions ---------------------------------------------------
[ -d "$SRC" ] || usage "src is not a directory: $SRC"
case "$SRC" in
  *[[:space:]]*) usage "paths with spaces are not supported: $SRC" ;;
esac
case "$SRC" in
  /*) ;;
  *) SRC=$(cd "$SRC" && pwd) ;;
esac
# resolve symlinks (macOS: /tmp vs /private/tmp would break worktree matching)
SRC=$(cd "$SRC" && pwd -P)
[ -d "$SRC/.git" ] || stop "src is not the main working copy (no .git directory inside): $SRC"
for cmd in rsync python3 git; do
  command -v "$cmd" >/dev/null 2>&1 || stop "required tool not found: $cmd"
done

GIT_DIR=$(git -C "$SRC" rev-parse --absolute-git-dir)
LOCKS=$(find "$GIT_DIR" -name '*.lock' -not -path '*/logs/*' | head -5)
if [ -n "$LOCKS" ]; then
  echo "lock files inside $GIT_DIR:" >&2
  echo "$LOCKS" | sed 's/^/  /' >&2
  stop "a git process may be running; freeze the repository first"
fi

# --- parse target ----------------------------------------------------------
HOST=
TPATH=
if [ "$(printf '%s' "$DEST" | cut -c1)" != "/" ]; then
  case "$DEST" in
    *:/*) HOST=${DEST%%:*}; TPATH=${DEST#*:} ;;
    *) usage "dest must be [user@]host:/abs/path or /abs/path: $DEST" ;;
  esac
  case "$HOST" in
    *[[:space:]]*) usage "host part contains spaces: $HOST" ;;
  esac
else
  TPATH=$DEST
fi
case "$TPATH" in
  *[[:space:]]*) usage "paths with spaces are not supported: $TPATH" ;;
esac
ZONE_DIR=${TPATH%/}
while :; do
  case "$ZONE_DIR" in
    */) ZONE_DIR=${ZONE_DIR%/} ;;
    *) break ;;
  esac
done
case "$ZONE_DIR" in
  */*) ZONE_DIR=${ZONE_DIR%/*} ;;
  *) stop "target has no parent directory: $TPATH" ;;
esac

# --- worktrees -------------------------------------------------------------
declare_worktree_line() { printf '  --worktree %s=%s\n' "$1" "$2"; }

WSOURCES=()
WRELS=()
i=0
while [ $i -lt ${#WT_ARGS[@]} ]; do
  arg=${WT_ARGS[$i]}
  case "$arg" in
    *=*) WSRC=${arg%%=*}; WREL=${arg#*=} ;;
    *) usage "--worktree needs SRC_PATH=REL_PATH: $arg" ;;
  esac
  case "$WSRC" in *[[:space:]]*) usage "paths with spaces: $WSRC" ;; esac
  case "$WREL" in
    /*|*..*|*[[:space:]]*) usage "REL_PATH must be relative without '..': $WREL" ;;
    "") usage "REL_PATH is empty" ;;
  esac
  [ ! -e "$SRC/$WREL" ] || stop "REL_PATH already exists in src: $SRC/$WREL"
  WSRC=$(cd "$WSRC" && pwd -P)
  WREG=$(git -C "$SRC" worktree list --porcelain | grep "^worktree $WSRC\$" || true)
  [ -n "$WREG" ] || stop "--worktree source is not a registered worktree of src: $WSRC"
  case "$WSRC" in
    "$SRC"|"$SRC"/*) stop "--worktree source must lie outside src: $WSRC" ;;
  esac
  WSOURCES+=("$WSRC"); WRELS+=("$WREL")
  i=$((i + 1))
done

# undeclared external worktrees: loud STOP with ready --worktree lines
TMPFILE=$(mktemp /tmp/copy_repo_undeclared.XXXXXX)
git -C "$SRC" worktree list --porcelain | while IFS= read -r line; do
  case "$line" in
    worktree\ *) echo "${line#worktree }" ;;
  esac
done | tail -n +2 | while IFS= read -r wtpath; do
  [ -n "$wtpath" ] || continue
  case "$wtpath" in
    "$SRC"|"$SRC"/*) continue ;;
  esac
  [ -d "$wtpath" ] || continue
  known=0
  j=0
  while [ $j -lt ${#WRELS[@]} ]; do
    [ "$(cd "${WSOURCES[$j]}" && pwd -P)" = "$wtpath" ] && known=1
    j=$((j + 1))
  done
  if [ "$known" = 0 ]; then
    echo "UNDECLARED: $wtpath"
    declare_worktree_line "$wtpath" ".claude/worktrees/$(basename "$wtpath")"
  fi
done > "$TMPFILE" || true
if [ -s "$TMPFILE" ]; then
  cat "$TMPFILE" >&2
  rm -f "$TMPFILE"
  stop "existing external worktree(s) not declared via --worktree (see the ready lines above)"
fi
rm -f "$TMPFILE"

# --- exclusions of the operator ---------------------------------------------
# --exclude names a directory from the root of the copied trees (/node_modules/):
# the same value the inventory takes with its --exclude, so that the comparison
# leaves out exactly what the copy leaves out. No wildcards, no '..'. A
# directory that holds tracked files is refused: the copy would lose it.
# The rule is the same as normalize_excludes() in repo_inventory.py: change both together.
EXC_REL=()
if [ ${#EXCLUDES[@]} -gt 0 ]; then
  k=0
  while [ $k -lt ${#EXCLUDES[@]} ]; do
    pat=${EXCLUDES[$k]}
    case "$pat" in /*) ;; *) usage "--exclude needs a directory named from the root of the repository: /node_modules/ (got $pat)" ;; esac
    rel=${pat#/}; rel=${rel%/}
    case "$rel" in ''|/*|*' '*|*'*'*|*'?'*|*'['*|*'\'*) usage "--exclude needs a directory named from the root of the repository, without wildcards: /node_modules/ (got $pat)" ;; esac
    case "/$rel/" in */../*|*/./*|*/.git/*) usage "--exclude must not name .git, . or ..: got $pat" ;; esac
    EXC_REL+=("$rel"); EXCLUDES[$k]="/$rel/"
    k=$((k + 1))
  done
  for t in "$SRC" ${WSOURCES[@]+"${WSOURCES[@]}"}; do
    k=0
    while [ $k -lt ${#EXC_REL[@]} ]; do
      n=$(git -C "$t" ls-files -- "${EXC_REL[$k]}" </dev/null | wc -l | tr -d ' ')
      [ "${n:-0}" -eq 0 ] || stop "--exclude /${EXC_REL[$k]}/ holds $n tracked file(s) in $t: the copy would lose them"
      k=$((k + 1))
    done
  done
fi

# --- source-OS metadata decision ------------------------------------------
WT_SRC_LIST=$(
  j=0
  while [ $j -lt ${#WRELS[@]} ]; do
    printf '%s\n' "${WSOURCES[$j]}"
    j=$((j + 1))
  done
)
tracked_meta() { git -C "$1" ls-files -z | python3 -c '
import sys
n = 0
for p in sys.stdin.buffer.read().split(b"\0"):
    if not p:
        continue
    base = p.rsplit(b"/", 1)[-1]
    if base == b".DS_Store" or base == b"Icon\r" or base.startswith(b"._"):
        n += 1
print(n)'; }

META_TOTAL=0
for t in "$SRC" $WT_SRC_LIST; do
  n=$(tracked_meta "$t" || echo 0)
  META_TOTAL=$((META_TOTAL + n))
done
# the exact name of the folder-icon file ends with a carriage return
ICON_NAME=$(printf 'Icon\r')
RSYNC_EXCL=()
if [ "$META_TOTAL" -eq 0 ]; then
  log "metadata: 0 tracked; excluding .DS_Store, ._*, Icon<CR> from the copy"
  RSYNC_EXCL=(--exclude .DS_Store --exclude '._*' --exclude "$ICON_NAME")
else
  echo "WARN metadata: $META_TOTAL tracked metadata file(s) MUST reach the target; no exclusions added" >&2
fi
if [ ${#EXCLUDES[@]} -gt 0 ]; then
  k=0
  while [ $k -lt ${#EXCLUDES[@]} ]; do
    RSYNC_EXCL+=(--exclude "${EXCLUDES[$k]}")
    k=$((k + 1))
  done
fi

# --- sizes and free space --------------------------------------------------
SRC_KB=0
for t in "$SRC" $WT_SRC_LIST; do
  kb=$(du -sk "$t" | awk '{print $1}')
  SRC_KB=$((SRC_KB + kb))
done
# the excluded directories do not travel, in the main tree and in every copied
# worktree alike: they need no room on the target
EXC_KB=0
EXC_NOTE=
if [ ${#EXC_REL[@]} -gt 0 ]; then
  for t in "$SRC" ${WSOURCES[@]+"${WSOURCES[@]}"}; do
    k=0
    while [ $k -lt ${#EXC_REL[@]} ]; do
      if [ -d "$t/${EXC_REL[$k]}" ]; then
        kb=$(du -sk "$t/${EXC_REL[$k]}" | awk '{print $1}')
        EXC_KB=$((EXC_KB + kb))
      fi
      k=$((k + 1))
    done
  done
  SRC_KB=$((SRC_KB - EXC_KB)); [ "$SRC_KB" -gt 0 ] || SRC_KB=0
  [ "$EXC_KB" -gt 0 ] && EXC_NOTE=" (without $EXC_KB KiB of the excluded directories)"
fi
NEED_KB=$((SRC_KB * 13 / 10))
log "size: source $SRC_KB KiB$EXC_NOTE; needed on target >= $NEED_KB KiB (x1.3)"

# --- preconditions on the target ------------------------------------------
# the ssh command: the system one, or a stand-in for rehearsals (REPO_MIGRATION_SSH)
SSHCMD=ssh
[ -n "${REPO_MIGRATION_SSH:-}" ] && SSHCMD=$REPO_MIGRATION_SSH
run_remote() {
  # $1 = remote script text; executed with bash -s; values are embedded in
  # the script text (printf %q), nothing secret travels as an argument.
  printf '%s' "$1" | $SSHCMD -o BatchMode=yes -o ConnectTimeout=20 $SSHOPTS "$HOST" bash -s
}

if [ -n "$HOST" ]; then
  REMOTE_SCRIPT=$(TARGET_PATH=$TPATH ZONE_DIR=$ZONE_DIR NEED_KB=$NEED_KB RESUME=$RESUME bash -c '
    printf "TARGET_PATH=%q\nZONE_DIR=%q\nNEED_KB=%q\nRESUME=%q\n" "$TARGET_PATH" "$ZONE_DIR" "$NEED_KB" "$RESUME"'
  )
  REMOTE_SCRIPT="$REMOTE_SCRIPT"'
echo "STEP remote-pre: rsync: $(command -v rsync || echo MISSING)"
command -v rsync >/dev/null 2>&1 || { echo "RESULT: STOPPED: no rsync on the target"; exit 31; }
[ -d "$ZONE_DIR" ] || { echo "RESULT: STOPPED: zone directory does not exist: $ZONE_DIR"; exit 31; }
MYUID=$(id -u); OWNERUID=$(stat -c %u "$ZONE_DIR")
echo "STEP remote-pre: uid=$MYUID owner=$OWNERUID"
[ "$MYUID" = "$OWNERUID" ] || { echo "RESULT: STOPPED: uid $MYUID is not the owner $OWNERUID of $ZONE_DIR (user dev cannot write foreign files)"; exit 31; }
if [ -e "$TARGET_PATH" ]; then
  if [ -n "$(ls -A "$TARGET_PATH" 2>/dev/null)" ]; then
    if [ "$RESUME" != "1" ]; then echo "RESULT: STOPPED: target exists and is not empty: $TARGET_PATH"; exit 31; fi
    [ -d "$TARGET_PATH/.git" ] || { echo "RESULT: STOPPED: --resume requires .git inside the target"; exit 31; }
    echo "STEP remote-pre: resuming into existing target"
  else
    echo "STEP remote-pre: target exists but is empty"
  fi
else
  echo "STEP remote-pre: target absent (first copy)"
fi
AVAIL=$(df -Pk "$ZONE_DIR" | awk "NR==2{print \$4}")
[ -n "$AVAIL" ] || { echo "RESULT: STOPPED: cannot read free space on $ZONE_DIR"; exit 31; }
echo "STEP remote-pre: avail=$AVAIL KiB needed=$NEED_KB KiB"
[ "$AVAIL" -ge "$NEED_KB" ] || { echo "RESULT: STOPPED: not enough free space: avail $AVAIL KiB < needed $NEED_KB KiB"; exit 31; }
echo "REMOTE_PRE_OK"
'
  set +e
  REMOTE_PRE=$(run_remote "$REMOTE_SCRIPT")
  REMOTE_RC=$?
  set -e
  if [ "$REMOTE_RC" -ne 0 ]; then
    printf '%s\n' "$REMOTE_PRE"
    if [ "$REMOTE_RC" -eq 31 ]; then
      stop "a precondition on the target is not met (lines above)"
    fi
    fail "remote preconditions failed (ssh rc=$REMOTE_RC)"
  fi
  printf '%s\n' "$REMOTE_PRE"
else
  command -v rsync >/dev/null 2>&1 || stop "rsync not found"
  [ -d "$ZONE_DIR" ] || stop "zone directory does not exist: $ZONE_DIR"
  if [ -e "$TPATH" ]; then
    if [ -n "$(ls -A "$TPATH" 2>/dev/null)" ]; then
      [ "$RESUME" = "1" ] || stop "target exists and is not empty: $TPATH"
      [ -d "$TPATH/.git" ] || stop "--resume requires .git inside the target"
      log "pre: resuming into existing target"
    else
      log "pre: target exists but is empty"
    fi
  else
    log "pre: target absent (first copy)"
  fi
  AVAIL=$(df -Pk "$ZONE_DIR" | awk 'NR==2{print $4}')
  [ -n "$AVAIL" ] || stop "cannot read free space on $ZONE_DIR"
  log "pre: avail=$AVAIL KiB needed=$NEED_KB KiB"
  [ "$AVAIL" -ge "$NEED_KB" ] || stop "not enough free space: avail $AVAIL KiB < needed $NEED_KB KiB"
fi

# --- rsync invocation helpers ---------------------------------------------
DELFLAG=
[ "$RESUME" = "1" ] && DELFLAG=--delete
RSH=()
TARGET_URI="$TPATH"
if [ -n "$HOST" ]; then
  # -e takes ONE value: rsync hands the whole string to the shell it spawns.
  # As separate words ("-e ssh -o BatchMode=yes …") both GNU rsync and
  # openrsync read the rest as their own options and operands.
  RSH=(-e "$SSHCMD -o BatchMode=yes -o ConnectTimeout=20 $SSHOPTS")
  TARGET_URI="$HOST:$TPATH"
fi

rsync_pair() { # $1 src $2 dst
  local -a PROT=()
  # the main pair must never --delete the destination dirs of the declared
  # external trees living inside TARGET (first copy: they are not in src anyway)
  if [ "$1" = "$SRC" ] && [ ${#WRELS[@]} -gt 0 ]; then
    local j2=0
    while [ $j2 -lt ${#WRELS[@]} ]; do
      PROT+=(--exclude "/${WRELS[$j2]}")
      j2=$((j2 + 1))
    done
  fi
  rsync -a $DELFLAG "${PROT[@]+"${PROT[@]}"}" "${RSYNC_EXCL[@]+"${RSYNC_EXCL[@]}"}" "${RSH[@]+"${RSH[@]}"}" --stats -- "$1/" "$2/"
  return $?
}

dry_pair() { # $1 src $2 dst -> item list on stdout
  local -a PROT=()
  if [ "$1" = "$SRC" ] && [ ${#WRELS[@]} -gt 0 ]; then
    local j2=0
    while [ $j2 -lt ${#WRELS[@]} ]; do
      PROT+=(--exclude "/${WRELS[$j2]}")
      j2=$((j2 + 1))
    done
  fi
  rsync -ani $DELFLAG "${PROT[@]+"${PROT[@]}"}" "${RSYNC_EXCL[@]+"${RSYNC_EXCL[@]}"}" "${RSH[@]+"${RSH[@]}"}" -- "$1/" "$2/"
}

# --- dry-run plan ----------------------------------------------------------
if [ "$GO" != "1" ]; then
  echo "PLAN src=$SRC"
  echo "PLAN dest=$TARGET_URI"
  j=0
  while [ $j -lt ${#WRELS[@]} ]; do
    echo "PLAN worktree ${WSOURCES[$j]} -> $TARGET_URI/${WRELS[$j]}"
    j=$((j + 1))
  done
  # RSYNC_EXCL holds pairs: the option word and its pattern
  if [ ${#RSYNC_EXCL[@]} -gt 0 ]; then
    k=0
    while [ $k -lt ${#RSYNC_EXCL[@]} ]; do
      echo "PLAN ${RSYNC_EXCL[$k]} ${RSYNC_EXCL[$((k + 1))]}"
      k=$((k + 2))
    done
  fi
  TOTAL_ITEMS=0
  log "dry-run: counting items to transfer"
  set +e
  LIST=$(dry_pair "$SRC" "$TARGET_URI")
  RC=$?
  set -e
  if [ "$RC" -ne 0 ] && [ "$RC" -ne 24 ]; then
    printf '%s\n' "$LIST" | tail -5 >&2
    fail "rsync -ani failed (rc=$RC)"
  fi
  N=$(printf '%s\n' "$LIST" | grep '^[<>ch.]' | grep -cv '^\.d\.\.t\.\.\.\.' || true)
  echo "PLAN items=$N (first 15:)"
  printf '%s\n' "$LIST" | head -15
  j=0
  while [ $j -lt ${#WRELS[@]} ]; do
    set +e
    LIST=$(dry_pair "${WSOURCES[$j]}" "$TARGET_URI/${WRELS[$j]}")
    RC=$?
    set -e
    if [ "$RC" -ne 0 ] && [ "$RC" -ne 24 ]; then
      printf '%s\n' "$LIST" | tail -5 >&2
      fail "rsync -ani failed (rc=$RC) on worktree ${WRELS[$j]}"
    fi
    N=$(printf '%s\n' "$LIST" | grep '^[<>ch.]' | grep -cv '^\.d\.\.t\.\.\.\.' || true)
    echo "PLAN worktree ${WRELS[$j]} items=$N"
    j=$((j + 1))
  done
  echo "nothing written; repeat with --go after the operator's approval"
  echo "RESULT: DRY-RUN src=$SRC_KB KiB dest=$TARGET_URI resume=$RESUME"
  exit 0
fi

# --- the copy (--go) -------------------------------------------------------
log "copy: main tree"
set +e
OUT=$(rsync_pair "$SRC" "$TARGET_URI")
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  if [ "$RC" -eq 24 ]; then
    echo "WARN rsync rc=24: some files vanished from the source during the copy (source not frozen)"
    fail "rsync rc=24; repeat the run"
  fi
  printf '%s\n' "$OUT" | tail -5 >&2
  fail "rsync failed (rc=$RC) on the main tree"
fi
j=0
while [ $j -lt ${#WRELS[@]} ]; do
  log "copy: worktree ${WRELS[$j]}"
  set +e
  OUT=$(rsync_pair "${WSOURCES[$j]}" "$TARGET_URI/${WRELS[$j]}")
  RC=$?
  set -e
  if [ "$RC" -ne 0 ]; then
    if [ "$RC" -eq 24 ]; then
      echo "WARN rsync rc=24: files vanished from worktree ${WRELS[$j]}"
      fail "rsync rc=24; repeat the run"
    fi
    printf '%s\n' "$OUT" | tail -5 >&2
    fail "rsync failed (rc=$RC) on worktree ${WRELS[$j]}"
  fi
  j=$((j + 1))
done

# --- post-copy verification ------------------------------------------------
VERIFY_FAIL=0
log "verify: rsync -ani per pair (expect empty; dir-mtime-only refreshes ignored)"
check_verify_list() { # $1 label $2 itemized list
  local label=$1 vf=$2 rest
  # copying external trees into TARGET refreshes parent-directory mtimes;
  # an itemize line ".d..t...." is a mtime-only dir entry, not a lost file
  rest=$(printf '%s\n' "$vf" | grep -v '^\.d\.\.t\.\.\.\.' || true)
  if [ -n "$rest" ]; then
    echo "verify: $label differences:" >&2
    printf '%s\n' "$rest" | head -40 >&2
    VERIFY_FAIL=1
  fi
}
set +e
VF=$(dry_pair "$SRC" "$TARGET_URI")
set -e
if [ -n "$VF" ]; then
  check_verify_list "main tree" "$VF"
fi
j=0
while [ $j -lt ${#WRELS[@]} ]; do
  set +e
  VF=$(dry_pair "${WSOURCES[$j]}" "$TARGET_URI/${WRELS[$j]}")
  set -e
  if [ -n "$VF" ]; then
    check_verify_list "worktree ${WRELS[$j]}" "$VF"
  fi
  j=$((j + 1))
done

if [ "$VERIFY_FAIL" != "0" ]; then
  fail "post-copy verification failed"
fi
echo "RESULT: COPIED $SRC -> $TARGET_URI (worktrees=${#WRELS[@]}, resume=$RESUME, verify clean)"
echo "NOTE the full comparison of the source and the target is repo_inventory.py --compare (step 6 of the route)"
exit 0
