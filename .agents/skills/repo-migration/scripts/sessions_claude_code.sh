#!/usr/bin/env bash
# sessions_claude_code.sh — run on the source machine: carry the Claude Code
# session materials of a repository (project transcript directories under
# ~/.claude/projects/, their file-history, and — when it has anything of its
# own — the per-project entry of ~/.claude.json) from the source machine to the
# devbox via the node's rsync, renaming the directories to the new paths.
# Without --go it is a read-only plan. Never prints the contents of transcripts
# or the values of ~/.claude.json (key names and counts only).
# The per-project entry is copied only when it carries allowed tools or MCP
# servers: otherwise there is nothing to copy, and opening the project on the
# devbox once gives the trust there. --copy-record copies it in any case.
# --test adds one short turn (a model call) in the smallest transferred session
# that has a user turn; the verdict is the CLI's own exit status AND a JSON
# result without an error.
# usage: sessions_claude_code.sh --src DIR --devbox-repo /var/lib/devbox/workspaces/<zone>/<repo>
#                                --node USER@HOST --host-path /var/lib/devbox --devbox ALIAS
#                                [--worktree SRC_PATH=REL_PATH]... [--go] [--test] [--copy-record]
#        (env REPO_MIGRATION_SSH replaces the ssh command: rehearsals on the local machine)
# exit codes: 0 ok, 1 refusal, 2 usage error, 3 not proven (ambiguous names; the
#             project entry not written because agent sessions run on the devbox).
set -eu
export LC_ALL=C

SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=20"
ssh_run() { if [ -n "${REPO_MIGRATION_SSH:-}" ]; then "$REPO_MIGRATION_SSH" "$@"; else ssh $SSH_OPTS "$@"; fi; }
rsync_to_node() { # $@ = rsync args after the -e option
    if [ -n "${REPO_MIGRATION_SSH:-}" ]; then rsync -a -e "$REPO_MIGRATION_SSH" "$@"; else rsync -a -e "ssh $SSH_OPTS" "$@"; fi
}

SRC=""; DEVREPO=""; NODE=""; HOSTPATH=""; DEVBOX=""
GO=0; TEST=0; COPY_RECORD=0
WT_OLD=(); WT_REL=()
die_usage() { echo "ERROR: usage: sessions_claude_code.sh --src DIR --devbox-repo <repo-path> --node USER@HOST --host-path /var/lib/devbox --devbox ALIAS [--worktree SRC_PATH=REL_PATH]... [--go] [--test] [--copy-record]" >&2; exit 2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --src) [ $# -ge 2 ] || die_usage; SRC=$2; shift ;;
        --devbox-repo) [ $# -ge 2 ] || die_usage; DEVREPO=$2; shift ;;
        --node) [ $# -ge 2 ] || die_usage; NODE=$2; shift ;;
        --host-path) [ $# -ge 2 ] || die_usage; HOSTPATH=$2; shift ;;
        --devbox) [ $# -ge 2 ] || die_usage; DEVBOX=$2; shift ;;
        --worktree) [ $# -ge 2 ] || die_usage
            case "$2" in *=*) WT_OLD+=("${2%%=*}"); WT_REL+=("${2#*=}") ;; *) die_usage ;; esac
            shift ;;
        --go) GO=1 ;;
        --test) TEST=1 ;;
        --copy-record) COPY_RECORD=1 ;;
        -h|--help) die_usage ;;
        *) die_usage ;;
    esac
    shift
done
[ -n "$SRC" ] && [ -n "$DEVREPO" ] && [ -n "$NODE" ] && [ -n "$HOSTPATH" ] || die_usage
case "$DEVREPO" in *" "*) echo "ERROR: devbox-repo path must not contain spaces" >&2; exit 2 ;; esac
git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1 || { echo "ERROR: --src is not a git working copy" >&2; exit 2; }
# git records resolved paths; normalize the arguments so the comparisons hold
# even when the caller passes a path through a symlinked directory
SRC=$(cd "$SRC" && pwd -P)
i=0
while [ "$i" -lt "${#WT_OLD[@]}" ]; do
    WT_OLD[$i]=$(cd "${WT_OLD[$i]}" 2>/dev/null && pwd -P)
    i=$((i + 1))
done

TMPF=$(mktemp -d /tmp/sessions_cc.XXXXXX)
trap 'rm -rf "$TMPF"' EXIT
CLAUDE_HOME="$HOME/.claude"

# ---------------------------------------------------------------- mapping
MAP_SRC=(); MAP_DST=()
MAP_SRC+=("$SRC"); MAP_DST+=("$DEVREPO")
LIST=$(git -C "$SRC" worktree list --porcelain)
while IFS= read -r p; do
    [ -n "$p" ] || continue
    [ "$p" = "$SRC" ] && continue
    case "$p" in "$SRC"/) continue ;; "$SRC"/*)
        MAP_SRC+=("$p"); MAP_DST+=("$DEVREPO/${p#"$SRC"/}"); continue ;;
    esac
    # linked tree outside the source copy
    found=-1
    i=0
    while [ $i -lt ${#WT_OLD[@]} ]; do
        [ "${WT_OLD[$i]}" = "$p" ] && { found=$i; break; }
        i=$((i + 1))
    done
    if [ "$found" -ge 0 ]; then
        if [ -d "$p" ]; then MAP_SRC+=("$p"); MAP_DST+=("$DEVREPO/${WT_REL[$found]}"); fi
        continue
    fi
    if [ -d "$p" ]; then
        echo "STOP: worktree $p exists outside the source copy but is not declared with --worktree (like the plain copy, the script refuses to guess)" >&2
        exit 1
    fi
    echo "   worktree recorded at $p does not exist here: skipped"
done <<EOF2
$(printf '%s\n' "$LIST" | sed -n 's/^worktree //p')
EOF2

# ---------------------------------------------------------------- name rule
name_a() { printf '%s' "$1" | sed 's/[^A-Za-z0-9]/-/g'; }
name_b() { printf '%s' "$1" | sed 's#[/._]#-#g'; }
SRC_A=$(name_a "$SRC")
SRC_B=$(name_b "$SRC")
RULE=""
if [ "$SRC_A" != "$SRC_B" ]; then
    if [ -d "$CLAUDE_HOME/projects/$SRC_A" ] && [ -d "$CLAUDE_HOME/projects/$SRC_B" ]; then
        echo "NOT PROVEN: both name rules exist on this machine for $SRC and the names differ" >&2
        exit 3
    elif [ -d "$CLAUDE_HOME/projects/$SRC_A" ]; then RULE=A
    elif [ -d "$CLAUDE_HOME/projects/$SRC_B" ]; then RULE=B
    fi
else
    RULE=A
fi
if [ -n "$RULE" ] && [ ! -d "$CLAUDE_HOME/projects/$( [ "$RULE" = "A" ] && echo "$SRC_A" || echo "$SRC_B" )" ]; then
    RULE=""
fi
if [ -z "$RULE" ]; then
    case "$SRC" in
        *[!A-Za-z0-9/._-]*)
            echo "NOT PROVEN: no session directory under either name rule and the path has characters outside [A-Za-z0-9/._-]" >&2
            exit 3 ;;
        *)
            echo "no sessions for this project on this machine"
            echo "RESULT: nothing to do"
            exit 0 ;;
    esac
fi
name_for() { if [ "$RULE" = "A" ]; then name_a "$1"; else name_b "$1"; fi; }
echo "== name rule: $RULE (source dir: $( [ "$RULE" = "A" ] && echo "$SRC_A" || echo "$SRC_B" ))"

# ---------------------------------------------------------------- counts
transcripts() { ls "$1" 2>/dev/null | grep -c '\.jsonl$' || true; }
size_kib() { du -sk "$1" 2>/dev/null | awk '{print $1}'; }
fh_count() { # $1 = project dir; $2 = output file for ids
    : > "$2"
    for f in "$1"/*.jsonl; do
        [ -e "$f" ] || continue
        id=$(basename "$f"); id=${id%.jsonl}
        [ -d "$CLAUDE_HOME/file-history/$id" ] && printf '%s\n' "$id" >> "$2"
    done
    wc -l < "$2" | tr -d ' '
}
# CJ_OWN: does the record of the source carry anything of its own (allowed
# tools, MCP servers)? When it does not, there is nothing to copy: opening the
# project on the devbox once creates the record and the trust there.
CJ_ENTRY=0; CJ_HAS=0; CJ_OWN=0
if [ -f "$HOME/.claude.json" ]; then
    CJ_HAS=1
    CJ_ENTRY=$(python3 -I - "$SRC" <<'PY' 2>/dev/null || echo "?|0"
import json, os, sys
doc = json.load(open(os.path.expanduser("~/.claude.json")))
entry = (doc.get("projects") or {}).get(sys.argv[1])
if entry is None:
    print("absent|0")
else:
    own = [len(entry.get(k) or []) for k in ("allowedTools", "enabledMcpjsonServers", "disabledMcpjsonServers")]
    own.append(len(entry.get("mcpServers") or {}))
    text = "present, keys %d | allowedTools %d, mcpServers %d, project MCP %d enabled / %d disabled" % (len(entry), own[0], own[3], own[1], own[2])
    print(text + ("|1" if any(own) else "|0"))
PY
) || CJ_ENTRY="?|0"
    CJ_OWN=${CJ_ENTRY##*|}; CJ_ENTRY=${CJ_ENTRY%|*}
    # "?" — ~/.claude.json of the source could not be read: nothing is copied
    case "$CJ_ENTRY" in "?"*) CJ_OWN="?" ;; esac
fi

echo "== plan$( [ "$GO" -eq 1 ] && echo " + go" )"
STALE=0
i=0
while [ $i -lt ${#MAP_SRC[@]} ]; do
    s=${MAP_SRC[$i]}; d=${MAP_DST[$i]}
    pname=$(name_for "$s")
    nname=$(name_a "$d"); [ "$RULE" = "A" ] || nname=$(name_b "$d")
    sd="$CLAUDE_HOME/projects/$pname"
    if [ -d "$sd" ]; then
        t=$(transcripts "$sd"); kib=$(size_kib "$sd"); fh=$(fh_count "$sd" "$TMPF/ids.$i")
        fresh=$(find "$sd" -name '*.jsonl' -mmin -1 2>/dev/null | wc -l | tr -d ' ')
        [ "$fresh" -gt 0 ] && { echo "   WARN: $fresh transcript(s) modified within the last 60 seconds in $pname — sessions may be running; freeze the source first"; STALE=1; }
        if [ "$fh" = 0 ]; then fh="0 (none on the source)"; fi
        echo "   $pname -> $nname | transcripts $t | ${kib} KiB | file-history $fh"
    else
        echo "   $pname -> $nname | no local session directory"
        : > "$TMPF/ids.$i"
    fi
    i=$((i + 1))
done
echo "   ~/.claude.json: $( [ "$CJ_HAS" -eq 1 ] && echo exists || echo absent ) | record for the source: ${CJ_ENTRY}"
if [ "$CJ_OWN" = "?" ]; then
    echo "   WARN: ~/.claude.json could not be read on the source: the record will not be copied"
elif [ "$CJ_OWN" = 0 ] && [ "$COPY_RECORD" -eq 0 ]; then
    echo "   the record has nothing of its own: it will not be copied. Open the project on the devbox once and accept the trust dialogue there (to copy the record anyway: --copy-record)"
fi
if [ "$STALE" -eq 1 ]; then echo "   WARN: running sessions detected — the plan above may already be outdated"; fi
if [ "$GO" -eq 0 ]; then
    echo "RESULT: plan (nothing written)"
    exit 0
fi

# ---------------------------------------------------------------- --go
echo "== go: node preconditions"
pre="command -v rsync >/dev/null 2>&1 || { echo 'STOP: no rsync on the node'; exit 1; }
[ -d $(printf '%q' "$HOSTPATH/home") ] || { echo 'STOP: no home directory on the node'; exit 1; }
me=\$(id -u); owner=\$(stat -c %u $(printf '%q' "$HOSTPATH/home"))
[ \"\$me\" -eq \"\$owner\" ] || { echo \"STOP: your uid \$me is not the owner uid \$owner of the home tree\"; exit 1; }
echo NODE_OK"
if ! out=$(ssh_run "$NODE" "bash -c $(printf '%q' "$pre")" </dev/null); then
    echo "FAILED: node preconditions rejected the transfer: ${out:-<no output>}" >&2
    exit 1
fi
[ "$out" = "NODE_OK" ] || { echo "FAILED: node preconditions: $out" >&2; exit 1; }
echo "   node ok (rsync present, uid matches the owner of $HOSTPATH/home)"

PROJECTS_ROOT="$HOSTPATH/home/.claude/projects"
FH_ROOT="$HOSTPATH/home/.claude/file-history"
i=0
while [ $i -lt ${#MAP_SRC[@]} ]; do
    s=${MAP_SRC[$i]}; d=${MAP_DST[$i]}
    pname=$(name_for "$s")
    nname=$(name_a "$d"); [ "$RULE" = "A" ] || nname=$(name_b "$d")
    sd="$CLAUDE_HOME/projects/$pname"
    [ -d "$sd" ] || { i=$((i + 1)); continue; }
    dest="$PROJECTS_ROOT/$nname"
    echo "== copy $pname -> $nname"
    ssh_run "$NODE" "bash -c $(printf '%q' "mkdir -p -m 700 $(printf '%q' "$dest") && echo MKDIR_OK")" </dev/null >/dev/null \
        || { echo "FAILED: could not create $dest on the node" >&2; exit 1; }
    if ! stats=$(rsync_to_node --stats "$sd/" "$NODE:$dest/" 2>&1); then
        echo "FAILED: rsync of $pname exited nonzero" >&2
        printf '%s\n' "$stats" | tail -3 >&2
        exit 1
    fi
    echo "$stats" | sed -n -E 's/^Number of (regular )?files transferred: /   files transferred: /p; s/^Total transferred file size: /   transferred size: /p'
    i=$((i + 1))
done

echo "== go: file-history"
: > "$TMPF/allids"
i=0
while [ $i -lt ${#MAP_SRC[@]} ]; do
    [ -f "$TMPF/ids.$i" ] && cat "$TMPF/ids.$i" >> "$TMPF/allids"
    i=$((i + 1))
done
sort -u -o "$TMPF/allids" "$TMPF/allids"
if [ -s "$TMPF/allids" ]; then
    n=$(wc -l < "$TMPF/allids" | tr -d ' ')
    ssh_run "$NODE" "bash -c $(printf '%q' "mkdir -p -m 700 $(printf '%q' "$FH_ROOT") && echo MKDIR_OK")" </dev/null >/dev/null \
        || { echo "FAILED: could not create $FH_ROOT on the node" >&2; exit 1; }
    # -r is explicit: with --files-from the -a of GNU rsync does not imply recursion
    if ! rsync_to_node -r --files-from="$TMPF/allids" "$CLAUDE_HOME/file-history/" "$NODE:$FH_ROOT/"; then
        echo "FAILED: rsync of file-history exited nonzero" >&2
        exit 1
    fi
    echo "   sessions with file-history copied: $n"
else
    echo "   no file-history for these sessions"
fi

# ---- per-project entry of ~/.claude.json on the devbox (needs --devbox)
# ENTRY_STATE: written | kept | skipped (agent sessions are running on the devbox)
#              | not-needed (nothing of its own, or unreadable: not copied)
#              | no-source-entry | unknown (--devbox not given)
ENTRY_STATE=unknown
if [ "$CJ_OWN" = 0 ] && [ "$COPY_RECORD" -eq 0 ]; then
    echo "== go: the record of ~/.claude.json — not copied"
    echo "   the record of the source has nothing of its own (no allowed tools, no MCP servers). Open the project on the devbox once and accept the trust dialogue there"
    ENTRY_STATE=not-needed
elif [ "$CJ_OWN" = "?" ] && [ "$COPY_RECORD" -eq 0 ]; then
    echo "== go: the record of ~/.claude.json — not copied"
    echo "   ~/.claude.json could not be read on the source"
    ENTRY_STATE=not-needed
elif [ -n "$DEVBOX" ]; then
    echo "== go: the project entry of ~/.claude.json on the devbox"
    entry_path="$TMPF/entry.json"
    if CJ_HAS_STATUS=$(python3 -I - "$SRC" "${MAP_SRC[@]}" "${MAP_DST[@]}" <<'PY' > "$entry_path"
import json, os, sys
src = sys.argv[1]
rest = sys.argv[2:]
pairs = sorted([(rest[i], rest[i + 1]) for i in range(0, len(rest), 2)], key=lambda t: -len(t[0]))
path = os.path.expanduser("~/.claude.json")
doc = json.load(open(path, encoding="utf-8"))
entry = (doc.get("projects") or {}).get(src)
if entry is None:
    print("no entry on the source")
else:
    text = json.dumps(entry, ensure_ascii=False)
    for old, new in pairs:
        text = text.replace(old, new)
    print(text)
PY
); then
        if head -1 "$entry_path" | grep -q '^no entry on the source$'; then
            echo "   no entry on the source"
            ENTRY_STATE=no-source-entry
        else
            script="import json, os, sys, subprocess, time
new = sys.argv[1]
running = subprocess.run(['pgrep', '-x', 'claude'], capture_output=True).stdout.strip()
if running:
    print('skipped: claude is running (pids %s): the entry was not written' % running.decode()[:40])
    raise SystemExit(0)
entry = json.loads(sys.stdin.read())
path = os.path.expanduser('~/.claude.json')
doc = json.load(open(path, encoding='utf-8'))
ts = time.strftime('%Y%m%d-%H%M%S', time.gmtime())
backup = '%s.bak-%s-migration' % (path, ts)
n = 0
while os.path.exists(backup):
    n += 1
    backup = '%s.bak-%s-%d-migration' % (path, ts, n)
data = open(path, 'rb').read()
fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, data); os.close(fd)
if (doc.get('projects') or {}).get(new) is not None:
    print('kept: an entry already exists on the devbox (backup %s)' % os.path.basename(backup))
else:
    doc.setdefault('projects', {})[new] = entry
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, json.dumps(doc, ensure_ascii=False, indent=2).encode('utf-8')); os.close(fd)
    os.replace(tmp, path)
    keys = ', '.join(sorted(entry)) if isinstance(entry, dict) else ''
    print('written (backup %s; keys: %s)' % (os.path.basename(backup), keys))"
            entry_out=$(ssh_run "$DEVBOX" "python3 -c $(printf '%q' "$script") $(printf '%q' "$DEVREPO")" < "$entry_path") || { echo "FAILED: could not write the entry on the devbox" >&2; exit 1; }
            printf '%s\n' "$entry_out"
            case "$entry_out" in
                written*) ENTRY_STATE=written ;;
                kept:*) ENTRY_STATE=kept ;;
                skipped:*) ENTRY_STATE=skipped ;;
            esac
        fi
    else
        # the reader of the source record failed: not the same as "no record"
        echo "FAILED: the record of the source could not be read (~/.claude.json is not valid JSON or missing)" >&2
        exit 1
    fi
else
    echo "== go: --devbox not given: the ~/.claude.json entry and the verification are skipped"
fi

# ---------------------------------------------------------------- verify
if [ "$GO" -eq 1 ] && [ -n "$DEVBOX" ]; then
    echo "== verification"
    DIFFTOTAL=0
    i=0
    while [ $i -lt ${#MAP_SRC[@]} ]; do
        s=${MAP_SRC[$i]}; d=${MAP_DST[$i]}
        pname=$(name_for "$s"); nname=$(name_a "$d"); [ "$RULE" = "A" ] || nname=$(name_b "$d")
        sd="$CLAUDE_HOME/projects/$pname"
        lt=0; lfh=0
        if [ -d "$sd" ]; then lt=$(transcripts "$sd"); lfh=$(wc -l < "$TMPF/ids.$i" | tr -d ' '); fi
        remote=$(ssh_run "$DEVBOX" "bash -c $(printf '%q' "p=\$HOME/.claude/projects/$(printf '%q' "$nname"); rt=\$(ls \"\$p\" 2>/dev/null | grep -c '\\.jsonl\$' || true); rf=0; for f in \"\$p\"/*.jsonl; do [ -e \"\$f\" ] || continue; id=\$(basename \"\$f\"); id=\${id%.jsonl}; [ -d \$HOME/.claude/file-history/\$id ] && rf=\$((rf + 1)); done; echo \"\$rt \$rf\"")" </dev/null)
        rt=$(printf '%s' "$remote" | awk '{print $1}'); rf=$(printf '%s' "$remote" | awk '{print $2}')
        if [ "${lt:-0}" = "${rt:-x}" ] && [ "${lfh:-0}" = "${rf:-x}" ]; then
            echo "   OK $nname (transcripts $lt, file-history $lfh)"
        else
            echo "   DIFF $nname (source: transcripts ${lt:-?}, file-history ${lfh:-?}; devbox: ${rt:-?}, ${rf:-?})"
            DIFFTOTAL=$((DIFFTOTAL + 1))
        fi
        i=$((i + 1))
    done
    if [ "$DIFFTOTAL" -gt 0 ]; then
        echo "RESULT: FAILED: $DIFFTOTAL tree(s) differ" >&2
        exit 1
    fi
else
    echo "== verification skipped (needs --devbox with --go)"
fi

# ---------------------------------------------------------------- final result
# A skipped project entry leaves the workspace on the devbox untrusted (the CLI
# ignores the permissions of its project settings until the trust dialogue is
# accepted): not a failure, but not a finished move either.
if [ "$GO" -eq 1 ] && [ "$ENTRY_STATE" = skipped ]; then
    echo "RESULT: NOT PROVEN in part: transcripts and file-history are in place, but the project entry in ~/.claude.json is not written — agent sessions are running on the devbox. Repeat this command with --go in a window without them"
    [ "$TEST" -eq 1 ] || exit 3
    TEST_NOTE=1
fi

# ---------------------------------------------------------------- --test
if [ "$TEST" -eq 1 ]; then
    if [ "$GO" -eq 0 ]; then echo "STOP: --test only after --go" >&2; exit 2; fi
    [ -n "$DEVBOX" ] || { echo "STOP: --test needs --devbox" >&2; exit 2; }
    echo "== test: one short turn (print mode) in the smallest transferred session that has a turn"
    pname=$(name_for "$SRC")
    sd="$CLAUDE_HOME/projects/$pname"
    [ -d "$sd" ] || { echo "STOP: no local session directory for the main tree" >&2; exit 1; }
    # a transcript without a user turn is an empty session: the CLI reports it
    # as not found. The transcripts are compact JSON, but a space after the
    # colon is tolerated.
    sid=
    for f in $(ls -S "$sd"/*.jsonl 2>/dev/null); do
        grep -Eq '"type": *"user"' "$f" && sid=$(basename "$f") || true
    done
    sid=${sid%.jsonl}
    [ -n "$sid" ] || { echo "RESULT: NOT PROVEN: no transferred session has a turn to resume" >&2; exit 3; }
    # The exit status is the CLI's own (no pipe in between), and the verdict
    # needs a JSON result without an error: a message that is not JSON means
    # the session did not resume, whatever the exit status says.
    script="cli=\$(command -v claude || true)
[ -n \"\$cli\" ] || cli=\$(ls -d \$HOME/.vscode-server/extensions/anthropic.claude-code-*/resources/native-binary/claude 2>/dev/null | sort -V | tail -1)
[ -n \"\$cli\" ] && [ -x \"\$cli\" ] || { echo 'STOP: no claude CLI on the devbox'; exit 3; }
cd $(printf '%q' "$DEVREPO") || exit 1
t0=\$(date +%s)
out=\$(timeout 180 \"\$cli\" -p --resume $(printf '%q' "$sid") --output-format json 'Reply with exactly one word: continue' </dev/null 2>&1); rc=\$?
echo \"cli rc=\$rc in \$(( \$(date +%s) - t0 )) s\"
printf '%s\n' \"\$out\" | head -4 | cut -c1-240 | sed -E 's/[0-9a-f]{8}-[0-9a-f-]{27}/<id>/g' | sed 's/^/   | /'
printf '%s' \"\$out\" | python3 -c \"
import json, sys
raw = sys.stdin.read().strip()
lines = [l for l in raw.splitlines() if l.lstrip().startswith('{')]
try:
    d = json.loads(lines[-1])
except Exception as e:
    print('verdict: NOT RESUMED: the CLI printed no JSON result'); raise SystemExit(2)
ok = (d.get('is_error') in (False, None)) and (d.get('num_turns') or 0) >= 1
print('verdict: %s | is_error: %s | session_id: %s | turns: %s | answer: %r' % ('RESUMED' if ok else 'NOT RESUMED', d.get('is_error'), str(d.get('session_id'))[:8], d.get('num_turns'), str(d.get('result'))[:80]))
raise SystemExit(0 if ok else 1)\"; jrc=\$?
[ \"\$rc\" -eq 0 ] && [ \"\$jrc\" -eq 0 ]"
    rc=0
    ssh_run "$DEVBOX" "bash -c $(printf '%q' "$script")" </dev/null || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "   the session resumed on the devbox"
    elif [ "$rc" -eq 3 ]; then
        echo "RESULT: NOT PROVEN: no CLI on the devbox" >&2; exit 3
    else
        echo "RESULT: FAILED: the session did not resume on the devbox (lines above)" >&2; exit 1
    fi
    if [ "${TEST_NOTE:-0}" -eq 1 ]; then
        echo "RESULT: NOT PROVEN in part: the session resumed, but the project entry in ~/.claude.json is not written — agent sessions are running on the devbox. Repeat this command with --go in a window without them"
        exit 3
    fi
    echo "RESULT: OK (test turn resumed)"
    exit 0
fi
echo "RESULT: OK"
