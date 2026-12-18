#!/usr/bin/env bash
# after_copy.sh — run on the devbox right after a repository was copied there as-is
# (rsync over ssh into the node tree). Re-points linked worktrees to the new
# paths with `git worktree repair` only (no index writes: GIT_OPTIONAL_LOCKS=0
# everywhere), then prints a read-only report: per-tree HEAD/branch/staged/
# unstaged/untracked, tracked executables without the exec bit, tracked
# symlinks that are not symlinks, source-OS metadata files, lock files,
# effective line-ending and case/mode config, hooks and their interpreters,
# submodule summary, missing linked trees. Tracked files lying on disk under
# another Unicode form of their name are renamed to the name of the index.
# With --unset-source-keys the source-OS leftovers core.ignorecase and
# core.precomposeunicode are removed from the local config of the main tree
# (a repository moved from macOS keeps both; they mislead git on a
# case-sensitive filesystem). Only <git-dir>/config is touched; if
# extensions.worktreeConfig is on, a note is printed.
# The script never reads stdin (it is fed to `bash -s` over ssh) and never
# writes anything in the repository but git's own worktree metadata, those
# renames and those two config keys. --no-repair is the report-only mode:
# none of it is done, all of it is reported.
# usage: after_copy.sh <repo-path-on-devbox> [--moved OLD_ABS_PATH=NEW_ABS_PATH]... [--no-repair] [--unset-source-keys]
# exit codes: 0 ok (also with warnings), 1 failed, 2 usage error, 3 not proven.
set -eu
export GIT_OPTIONAL_LOCKS=0
export LC_ALL=C

die_usage() { echo "ERROR: usage: after_copy.sh <repo-path-on-devbox> [--moved OLD=NEW]... [--no-repair] [--unset-source-keys]" >&2; exit 2; }

REPO=""
NO_REPAIR=0
UNSET_SRC=0
MOVED_OLD=()
MOVED_NEW=()
while [ $# -gt 0 ]; do
    case "$1" in
        --no-repair) NO_REPAIR=1 ;;
        --unset-source-keys) UNSET_SRC=1 ;;
        --moved)
            [ $# -ge 2 ] || die_usage
            case "$2" in *=*) : ;; *) die_usage ;; esac
            MOVED_OLD+=("${2%%=*}"); MOVED_NEW+=("${2#*=}"); shift ;;
        -h|--help) die_usage ;;
        -*) die_usage ;;
        *) [ -z "$REPO" ] || die_usage; REPO=$1 ;;
    esac
    shift
done
[ -n "$REPO" ] || die_usage
case "$REPO" in *" "*) echo "ERROR: repo path must not contain spaces" >&2; exit 2 ;; esac
[ -d "$REPO" ] || { echo "ERROR: not a directory: $REPO" >&2; exit 1; }

git_out() { git -C "$REPO" "$@" </dev/null; }

git_out rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "ERROR: not a git working copy: $REPO" >&2; exit 1; }
GIT_DIR=$(git_out rev-parse --absolute-git-dir)

WARN=0
FAIL=0
TMPF=$(mktemp /tmp/after_copy.XXXXXX)
trap 'rm -f "$TMPF" "$TMPF.sym" "$TMPF.meta" "$TMPF.tracked" "$TMPF.names"' EXIT
# the exact name of the folder-icon file ends with a carriage return
ICON_NAME=$(printf 'Icon\r')
warnings() { WARN=$((WARN + $1)); }
failed() { FAIL=$((FAIL + $1)); }

# ---------------------------------------------------------------- inventory
LIST_BEFORE=$(git_out worktree list --porcelain)
MAIN_TREE=$(printf '%s\n' "$LIST_BEFORE" | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN_TREE" ] || { echo "ERROR: git worktree list returned nothing" >&2; exit 1; }

LINKED_REC=()   # recorded (old) paths of linked worktrees
while IFS= read -r p; do
    [ -n "$p" ] || continue
    [ "$p" = "$MAIN_TREE" ] || LINKED_REC+=("$p")
done <<EOF2
$(printf '%s\n' "$LIST_BEFORE" | sed -n 's/^worktree //p')
EOF2
N_LINKED=${#LINKED_REC[@]}
echo "== repository: $REPO (git dir: $GIT_DIR)"
echo "   worktrees recorded: main + $N_LINKED linked"

# every worktree of this repository must resolve into the git dir of the
# copied main repository (not into some other repository's git dir)
REPO_REAL=$(cd "$REPO" && pwd -P)
# OLD_ROOT: the main-tree path recorded on the source machine, recovered from
# the .git pointer file of a linked tree that was copied together with the
# repository (gitdir: <OLD_ROOT>/.git/worktrees/<name>). A pointer that
# already names this repository belongs to a tree repaired earlier.
OLD_ROOT=""
N_POINTED_HERE=0
if [ "$N_LINKED" -gt 0 ]; then
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        t=$(sed -n 's/^gitdir: //p' "$f" | head -1)
        case "$t" in
            */.git/worktrees/*)
                b=$(basename "$t")
                # only pointers that really belong to this repository's admin area
                [ -d "$GIT_DIR/worktrees/$b" ] || continue
                r=${t%/.git/worktrees/*}
                rr=$(cd "$r" 2>/dev/null && pwd -P) || rr=$r
                if [ "$rr" = "$REPO_REAL" ]; then N_POINTED_HERE=$((N_POINTED_HERE + 1)); continue; fi
                if [ -z "$OLD_ROOT" ]; then OLD_ROOT=$r
                elif [ "$OLD_ROOT" != "$r" ]; then
                    echo "WARN: inconsistent recorded roots: $OLD_ROOT vs $r"; warnings 1
                fi ;;
        esac
    done <<EOF2
$(find "$REPO" -maxdepth 6 -name .git -type f 2>/dev/null)
EOF2
fi
echo "   OLD_ROOT recorded: ${OLD_ROOT:-<none>} | pointers already naming this repository: $N_POINTED_HERE"
if [ -z "$OLD_ROOT" ] && [ "$N_POINTED_HERE" -eq 0 ] && [ "$N_LINKED" -gt 0 ]; then
    echo "   WARN: the recorded source root was not found (no linked tree was copied inside the repository); an external tree is looked up at <repo>/.claude/worktrees/<name>" >&2
    warnings 1
fi
# The pointers of the copied linked trees name the source repository. When
# that repository exists on this machine (a copy made on the same machine),
# 'git worktree repair <paths>' follows the pointers and re-points the
# worktrees of the SOURCE to the copy. A real move never meets this; refuse.
if [ -n "$OLD_ROOT" ] && [ "$NO_REPAIR" -eq 0 ] && [ -e "$OLD_ROOT/.git" ]; then
    echo "RESULT: FAILED: the recorded source root exists on this machine ($OLD_ROOT/.git): this is a copy on the same machine, and 'git worktree repair' would re-point the worktrees of the source repository to the copy; not attempted" >&2
    exit 1
fi
# normalize --moved paths (git records resolved paths; the caller may pass
# path variants through symlinked directories such as /tmp -> /private/tmp)
norm() { case "$1" in */*) d=$(cd "${1%/*}" 2>/dev/null && pwd -P) || { printf '%s' "$1"; return; }; printf '%s%s' "${d%/}" "/${1##*/}" ;; *) printf '%s' "$1" ;; esac; }
i=0
while [ $i -lt ${#MOVED_OLD[@]} ]; do
    MOVED_OLD[$i]=$(norm "${MOVED_OLD[$i]}")
    MOVED_NEW[$i]=$(norm "${MOVED_NEW[$i]}")
    i=$((i + 1))
done

new_path_for() { # $1 = recorded old path of a linked worktree
    p=$1
    # already re-pointed (repaired earlier, or recorded path is the new one)
    case "$p" in "$REPO_REAL"|"$REPO_REAL"/*) printf '%s' "$p"; return ;; esac
    i2=0
    while [ "$i2" -lt ${#MOVED_NEW[@]} ]; do
        [ "${MOVED_NEW[$i2]}" = "$p" ] && { printf '%s' "$p"; return; }
        i2=$((i2 + 1))
    done
    if [ -n "$OLD_ROOT" ] && [ "$p" != "$OLD_ROOT" ] && [ "${p#"$OLD_ROOT"/}" != "$p" ]; then
        printf '%s/%s' "$REPO" "${p#"$OLD_ROOT"/}"
    else
        i=0; hit=""
        while [ $i -lt ${#MOVED_OLD[@]} ]; do
            [ "${MOVED_OLD[$i]}" = "$p" ] && { hit=${MOVED_NEW[$i]}; break; }
            i=$((i + 1))
        done
        if [ -n "$hit" ]; then printf '%s' "$hit"
        else printf '%s/.claude/worktrees/%s' "$REPO" "$(basename "$p")"; fi
    fi
}

tree_ok() {
    d=$(git -C "$1" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || return 1
    case "$d" in "$REPO_REAL"/.git|"$REPO_REAL"/.git/*) return 0 ;; *) return 1 ;; esac
}

# ---------------------------------------------------------------- repair
# where every linked tree lives now, and whether it already points at this
# repository (known before any repair, so that a report-only run names the
# already repaired trees correctly)
NEWPATHS=(); FIXED_BEFORE=()
i=0
while [ $i -lt $N_LINKED ]; do
    np=$(new_path_for "${LINKED_REC[$i]}")
    NEWPATHS+=("$np")
    if tree_ok "$np"; then FIXED_BEFORE+=(1); else FIXED_BEFORE+=(0); fi
    i=$((i + 1))
done
if [ "$NO_REPAIR" -eq 0 ] && [ "$N_LINKED" -gt 0 ]; then
    echo "== repair (one 'git worktree repair <new paths>' from the main tree)"
    # one call from the main tree with the new paths of the copied linked
    # trees; it re-points both the admin entries and the .git files of the
    # trees. No escalation: a repair without paths would follow the recorded
    # (old) pointers into whatever repository sits there.
    EXISTING_ARGS=()
    i=0
    while [ $i -lt $N_LINKED ]; do
        [ "${FIXED_BEFORE[$i]}" -eq 0 ] && [ -d "${NEWPATHS[$i]}" ] && EXISTING_ARGS+=("${NEWPATHS[$i]}")
        i=$((i + 1))
    done
    if [ ${#EXISTING_ARGS[@]} -gt 0 ]; then
        # git reports every pointer it re-pointed as "… incorrect": that is its
        # normal output of a successful repair, the verdict is below
        rerr=$(git -C "$REPO" worktree repair "${EXISTING_ARGS[@]}" </dev/null 2>&1) || true
        if [ -n "$rerr" ]; then
            echo "   git's own report of the pointers it re-pointed (not a failure):"
            printf '%s\n' "$rerr" | sed 's/^/     /'
        fi
    fi
fi

echo "== per-tree result"
MISSING=()
i=0
while [ $i -lt $N_LINKED ]; do
    rec=${LINKED_REC[$i]}
    np=${NEWPATHS[$i]}
    if [ ! -d "$np" ]; then
        echo "NOT FOUND $rec (not copied or not declared)"
        MISSING+=("$rec")
    elif tree_ok "$np"; then
        if [ "${FIXED_BEFORE[$i]:-0}" -eq 1 ]; then echo "ALREADY OK $np"; else echo "REPAIRED $np"; fi
    else
        if [ "$NO_REPAIR" -eq 1 ]; then why="--no-repair: not attempted"; else why="and could not be repaired"; fi
        echo "FAILED: linked tree exists but does not point at this repository ($why): $np" >&2
        failed 1
    fi
    i=$((i + 1))
done
if [ ${#MISSING[@]} -gt 0 ]; then
    echo "   hint: decide on 'git worktree prune' yourself for the missing trees above"
    warnings ${#MISSING[@]}
fi

# ---------------------------------------------------------------- names
# A tracked file may lie on disk under another Unicode form of its name: on a
# Mac the directory can keep the decomposed name (NFD) while the index holds
# the composed one (NFC). macOS does not tell the forms apart, and git there
# compares the recomposed name (core.precomposeunicode), so the source looks
# clean. Linux is exact: the copy shows such a file as deleted and untracked.
# It is renamed to the name of the index. The names come from the directory
# listing: os.path.lexists() answers "exists" for both forms on APFS, so a path
# test would see no difference on the source machine. With --no-repair the
# renames are only reported.
echo "== names: tracked paths whose name on disk differs from the index only by the Unicode form"
NAMES_RC=0
python3 - "$MAIN_TREE" "$NO_REPAIR" > "$TMPF.names" <<'PY' || NAMES_RC=$?
import os, subprocess, sys, unicodedata

try:
    sys.stdout.reconfigure(errors="replace")
except AttributeError:
    pass
repo, report_only = sys.argv[1], sys.argv[2] == "1"
env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
out = subprocess.run(["git", "-C", repo, "ls-files", "-z"], stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, env=env)
wanted = {}
for raw in out.stdout.split(b"\0"):
    if raw and not raw.isascii():
        d, _, b = raw.rpartition(b"/")
        wanted.setdefault(d, []).append(b)


def form(s):
    if unicodedata.is_normalized("NFC", s):
        return "NFC"
    return "NFD" if unicodedata.is_normalized("NFD", s) else "other"


renamed = planned = problems = 0
lines = []
for d in sorted(wanted):
    base = os.path.join(repo, os.fsdecode(d)) if d else repo
    try:
        names = os.listdir(os.fsencode(base))
    except OSError:
        continue
    present = set(names)
    for b in wanted[d]:
        if b in present:
            continue
        key = unicodedata.normalize("NFC", os.fsdecode(b))
        cands = [n for n in names if unicodedata.normalize("NFC", os.fsdecode(n)) == key]
        path = os.fsdecode(d + b"/" + b if d else b)
        if len(cands) != 1:
            # no candidate: the file is simply absent (deleted on the source) — git status reports it
            if cands:
                problems += 1
                lines.append("PROBLEM: %d names on disk equal the index name only after "
                             "normalization, none is exact: %s" % (len(cands), path))
            continue
        what = "%s (disk %s -> index %s)" % (path, form(os.fsdecode(cands[0])), form(os.fsdecode(b)))
        if report_only:
            planned += 1
            lines.append("WOULD RENAME " + what)
            continue
        try:
            os.rename(os.path.join(os.fsencode(base), cands[0]), os.path.join(os.fsencode(base), b))
        except OSError as e:
            problems += 1
            lines.append("PROBLEM: cannot rename to the name of the index %s: %s" % (path, e.strerror))
            continue
        renamed += 1
        lines.append("RENAMED " + what)
for text in lines[:20]:
    print("   " + text)
if len(lines) > 20:
    print("   ... %d more" % (len(lines) - 20))
print("NAMES renamed=%d planned=%d problems=%d" % (renamed, planned, problems))
sys.exit(1 if problems else 0)
PY
[ "$NAMES_RC" -eq 0 ] || [ -s "$TMPF.names" ] || { echo "ERROR: the name check did not run (rc=$NAMES_RC: git or python3 failed)" >&2; exit 1; }
cat "$TMPF.names"
n_names_problem=$(grep -c 'PROBLEM:' "$TMPF.names" || true)
n_names_planned=$(sed -n 's/^NAMES .* planned=\([0-9]*\).*/\1/p' "$TMPF.names")
[ -z "$n_names_planned" ] && { echo "ERROR: the name check gave no result line" >&2; exit 1; }
if [ "$n_names_problem" -gt 0 ]; then failed "$n_names_problem"; fi
if [ "$n_names_planned" -gt 0 ]; then
  # only --no-repair leaves them: without it every one of them was renamed above
  echo "   WARN: $n_names_planned tracked file(s) differ from the index by the Unicode form of the name: until they are renamed, git shows them here as deleted and untracked (run without --no-repair)" >&2
  warnings 1
fi

echo "== report after (read-only)"
LIST_AFTER=$(git_out worktree list --porcelain) || { echo "ERROR: git worktree list failed after repair" >&2; exit 1; }
NOWPATHS=()
while IFS= read -r p; do [ -n "$p" ] && NOWPATHS+=("$p"); done <<EOF2
$(printf '%s\n' "$LIST_AFTER" | sed -n 's/^worktree //p')
EOF2
i=0
while [ $i -lt ${#NOWPATHS[@]} ]; do
    w=${NOWPATHS[$i]}
    [ -d "$w" ] || { i=$((i + 1)); continue; }
    head=$(git -C "$w" rev-parse --short HEAD 2>/dev/null) || { echo "   ERROR: git failed in existing tree: $w" >&2; failed 1; i=$((i + 1)); continue; }
    br=$(git -C "$w" rev-parse --abbrev-ref HEAD 2>/dev/null)
    st=$(git -C "$w" status --porcelain 2>/dev/null) || { echo "   ERROR: git status failed in: $w" >&2; failed 1; i=$((i + 1)); continue; }
    staged=$(printf '%s\n' "$st" | grep -c '^[MARCDUI]') || staged=0
    unstaged=$(printf '%s\n' "$st" | grep -c '^.[MDATURC]') || unstaged=0
    untracked=$(printf '%s\n' "$st" | grep -c '^??') || untracked=0
    echo "   tree $w | HEAD $head | branch $br | staged $staged | unstaged $unstaged | untracked $untracked"
    i=$((i + 1))
done

# ------------------------------------------------- main-tree sanity checks
echo "== main-tree checks ($MAIN_TREE)"
# paths come raw (no C-quoting); the path of an entry follows a TAB, so names with spaces survive
LS_S=$(git -C "$MAIN_TREE" -c core.quotePath=false ls-files -s </dev/null) || { echo "ERROR: git ls-files failed" >&2; exit 1; }
# tracked executables without the exec bit (mode 100755)
n_exec=$(printf '%s\n' "$LS_S" | sed -n 's/^100755 [0-9a-f]* [0-9]\t//p' | while IFS= read -r f; do [ -e "$MAIN_TREE/$f" ] && [ ! -x "$MAIN_TREE/$f" ] && printf '%s\n' "$f"; done | tee "$TMPF" | wc -l)
echo "   tracked executables without the exec bit: $(printf '%d' "$n_exec")"
head -5 "$TMPF" | sed 's/^/     /'
if [ "$n_exec" -gt 0 ]; then echo "   FAILED: restore the exec bit or fix the mode in git" >&2; failed "$n_exec"; fi
true
# tracked symlinks (120000) that are not symlinks on disk
n_sym=$(printf '%s\n' "$LS_S" | sed -n 's/^120000 [0-9a-f]* [0-9]\t//p' | while IFS= read -r f; do [ -e "$MAIN_TREE/$f" ] && [ ! -L "$MAIN_TREE/$f" ] && printf '%s\n' "$f"; done | tee "$TMPF.sym" | wc -l)
echo "   tracked symlinks that are not symlinks: $(printf '%d' "$n_sym")"
head -5 "$TMPF.sym" | sed 's/^/     /'
if [ "$n_sym" -gt 0 ]; then echo "   FAILED: the copy replaced symlinks with regular files" >&2; failed "$n_sym"; fi
true
# source-OS metadata files (Finder/Copy hygiene): .DS_Store, ._*, Icon<CR>
META=$(find "$MAIN_TREE" \( -name .DS_Store -o -name '._*' -o -name "$ICON_NAME" \) -print 2>/dev/null) || META=""
n_meta_total=$(printf '%s\n' "$META" | sed '/^$/d' | wc -l)
tracked_of_meta=0; untracked_of_meta=0
if [ "$n_meta_total" -gt 0 ]; then
    git -C "$MAIN_TREE" -c core.quotePath=false ls-files </dev/null > "$TMPF.tracked"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        rel=${f#"$MAIN_TREE"/}
        if grep -Fxq -- "$rel" "$TMPF.tracked"; then
            tracked_of_meta=$((tracked_of_meta + 1))
        else
            untracked_of_meta=$((untracked_of_meta + 1))
            printf '%s\n' "$rel" >> "$TMPF.meta"
        fi
    done <<EOF2
$META
EOF2
fi
echo "   source-OS metadata files: total $n_meta_total, tracked $tracked_of_meta, untracked $untracked_of_meta"
if [ -f "$TMPF.meta" ]; then head -5 "$TMPF.meta" | sed 's/^/     /'; fi
if [ "$untracked_of_meta" -gt 0 ]; then
    # harmless leftovers of a copy; copy_repo.sh excludes them, so their
    # presence only means that something went around it
    echo "   WARN: untracked metadata files of the source OS (harmless; deleted by the operator's decision)" >&2
    warnings "$untracked_of_meta"
fi
true
# lock files in the git dir
n_locks=$(find "$GIT_DIR" -maxdepth 3 -name '*.lock' -print 2>/dev/null | wc -l)
echo "   lock files in the git dir: $(printf '%d' "$n_locks")"
if [ "$n_locks" -gt 0 ]; then find "$GIT_DIR" -maxdepth 3 -name '*.lock' -print | head -5 | sed 's/^/     /'; echo "   FAILED: stale lock files from the copy" >&2; failed "$n_locks"; fi
# effective config
for k in core.autocrlf core.eol core.ignorecase core.filemode; do
    v=$(git -C "$MAIN_TREE" config --get "$k" </dev/null || true)
    [ -n "$v" ] || v=$(git -C "$MAIN_TREE" config --get-regexp "^$k\$" >/dev/null 2>&1 && echo '(set, empty)' || echo unset)
    echo "   $k = $v"
done
acrlf=$(git -C "$MAIN_TREE" config --get core.autocrlf </dev/null || echo false)
ceol=$(git -C "$MAIN_TREE" config --get core.eol </dev/null || echo native)
if [ "$acrlf" != "false" ] || { [ "$ceol" != "native" ] && [ "$ceol" != "unset" ]; }; then
    echo "   WARN: core.autocrlf/core.eol differ from false/native: git may show edits that are not there after the move" >&2
    warnings 1
fi
# source-OS leftovers in the local config: core.ignorecase and
# core.precomposeunicode come with a repository moved from macOS and mislead
# git on the case-sensitive filesystem of the devbox. --unset-source-keys
# removes both from the main tree's .git/config (a plan default confirmed by
# the operator); other keys (core.filemode, core.autocrlf, core.eol) stay.
if [ "$UNSET_SRC" -eq 1 ]; then
    if [ "$(git -C "$MAIN_TREE" config --type=bool --get extensions.worktreeConfig </dev/null 2>/dev/null || echo false)" = "true" ]; then
        echo "   NOTE: extensions.worktreeConfig is on: config values may also live in per-worktree files (not touched here)"
    fi
    n_set=0   # keys found in the local config; an empty value counts as found
    for k in core.ignorecase core.precomposeunicode; do
        # 1 = no such entry locally. Any other non-zero code (several entries, an
        # unreadable file) is not "absent": the key is reported and the unset below fails loudly.
        rc=0; git -C "$MAIN_TREE" config --local --get "$k" </dev/null >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq 1 ] && continue
        v=$(git -C "$MAIN_TREE" config --local --get "$k" </dev/null 2>/dev/null || true)
        v=${v:-<empty>}
        n_set=$((n_set + 1))
        if [ "$NO_REPAIR" -eq 1 ]; then
            echo "   WOULD UNSET: $k (local: $v)"
        elif git -C "$MAIN_TREE" config --local --unset "$k" </dev/null 2>/dev/null; then
            echo "   UNSET: $k (local: $v)"
            # the local entry is gone; a value from a wider scope (global, system) stays effective
            eff=$(git -C "$MAIN_TREE" config --get "$k" </dev/null || echo unset)
            if [ "$eff" != unset ]; then
                echo "   NOTE: $k is still effective from a wider scope (global or system): $eff"
            fi
        else
            echo "   FAILED: could not unset $k (local: $v)" >&2
            failed 1
        fi
    done
    if [ "$n_set" -eq 0 ]; then
        echo "   nothing to unset: neither core.ignorecase nor core.precomposeunicode is set locally"
    fi
fi
icase=$(git -C "$MAIN_TREE" config --local --get core.ignorecase </dev/null || echo unset)
if [ "$icase" = "true" ] && [ "$(uname -s)" = "Linux" ]; then
    echo "   WARN: core.ignorecase=true (and core.precomposeunicode) came with the copy from the source OS; on the case-sensitive filesystem of the devbox" >&2
    echo "         git will not notice renames that differ only in case. Both keys are leftovers of the source OS; the default plan removes them" >&2
    echo "         with --unset-source-keys. By the operator's word only: git config --local --unset core.ignorecase" >&2
    echo "         (and git config --local --unset core.precomposeunicode)" >&2
    warnings 1
fi
# hooks: the effective hooks directory (core.hooksPath or <git-dir>/hooks)
HOOKDIR=$(git -C "$MAIN_TREE" rev-parse --git-path hooks </dev/null) || HOOKDIR=
case "$HOOKDIR" in /*) ;; *) HOOKDIR="$MAIN_TREE/$HOOKDIR" ;; esac
echo "   hooks:"
while IFS= read -r h; do
    [ -n "$h" ] || continue
    name=$(basename "$h")
    case "$name" in *.sample) continue ;; esac
    interp=$(sed -n '1s/^#! *//p' "$h" 2>/dev/null | head -1)
    if [ -n "$interp" ]; then
        case "$interp" in
            /usr/bin/env\ *|/bin/env\ *|env\ *) inter=$(printf '%s' "$interp" | awk '{print $2}') ;;
            *) inter=$interp ;;
        esac
        if command -v "$inter" >/dev/null 2>&1; then
            echo "     $name -> $inter (present)"
        else
            echo "     $name -> $inter (WARN: interpreter not found)"; warnings 1
        fi
    else
        echo "     $name -> no shebang (WARN)"; warnings 1
    fi
done <<EOF2
$(find "$HOOKDIR" -maxdepth 1 -type f 2>/dev/null)
EOF2
# submodules
if [ -f "$MAIN_TREE/.gitmodules" ]; then
    echo "   submodules:"
    SUBS=$(git -C "$MAIN_TREE" submodule status </dev/null 2>&1) || { echo "     ERROR: git submodule status failed" >&2; failed 1; }
    for pre in ' ' '-' '+' 'U'; do
        n=$(printf '%s\n' "$SUBS" | grep -c "^$pre") || n=0
        case $pre in ' ') lbl="ok";; '-') lbl="not initialized";; '+') lbl="checked-out at another commit";; U) lbl="merge conflicts";; esac
        echo "     $lbl: $n"
    done
else
    echo "   submodules: none (.gitmodules absent)"
fi

# ---------------------------------------------------------------- verdict
if [ "$FAIL" -gt 0 ]; then echo "RESULT: FAILED: $FAIL failing item(s)"; exit 1
elif [ "$WARN" -gt 0 ]; then echo "RESULT: OK with $WARN warning(s)"; exit 0
else echo "RESULT: OK"; exit 0; fi
