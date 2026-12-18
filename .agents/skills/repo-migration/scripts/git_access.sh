#!/usr/bin/env bash
# git_access.sh — run on the source machine: inspect and set up git access of
# the devbox for a migrated repository. Values of credentials travel from the
# local helper into memory and through pipes only; the output carries
# lengths, counts and codes — never the values themselves. Secrets are never
# passed as command arguments.
# usage: git_access.sh --devbox ALIAS --repo /var/lib/devbox/workspaces/<zone>/<repo> [--src DIR]
#                      [--host-alias NAME]... [--identity-from-local] [--credential-from-local]
#                      [--fetch [--fetch-timeout SECONDS]] [--probe-push [BRANCH]]
#        (--probe-push creates and deletes a branch on the server: only on the operator's decision;
#         a fetch that does not finish in its time limit is NOT PROVEN, never a failed access)
#        (env REPO_MIGRATION_SSH replaces the ssh command: rehearsals on the local machine)
# exit codes: 0 ok, 1 refusal or failed condition, 2 usage error, 3 not proven (ssh silent / no python3 on devbox / fetch out of time).
set -eu
export LC_ALL=C

SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=20"
ssh_run() { if [ -n "${REPO_MIGRATION_SSH:-}" ]; then "$REPO_MIGRATION_SSH" "$@"; else ssh $SSH_OPTS "$@"; fi; }

DEVBOX=""; REPO=""; SRC=""
IDENT=0; CRED=0; FETCH=0; PROBE=0; BRANCH=""; FT=180
HOST_ALIASES=()
die_usage() { echo "ERROR: usage: git_access.sh --devbox ALIAS --repo <repo-path> [--src DIR] [--host-alias NAME]... [--identity-from-local] [--credential-from-local] [--fetch [--fetch-timeout SECONDS]] [--probe-push [BRANCH]]" >&2; exit 2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --devbox) [ $# -ge 2 ] || die_usage; DEVBOX=$2; shift ;;
        --repo) [ $# -ge 2 ] || die_usage; REPO=$2; shift ;;
        --src) [ $# -ge 2 ] || die_usage; SRC=$2; shift ;;
        --host-alias) [ $# -ge 2 ] || die_usage; HOST_ALIASES+=("$2"); shift ;;
        --fetch-timeout) [ $# -ge 2 ] || die_usage; case "$2" in ''|*[!0-9]*) die_usage ;; esac; FT=$2; shift ;;
        --identity-from-local) IDENT=1 ;;
        --credential-from-local) CRED=1 ;;
        --fetch) FETCH=1 ;;
        --probe-push) PROBE=1; if [ $# -ge 2 ]; then case "$2" in -*) : ;; *) BRANCH=$2; shift ;; esac; fi ;;
        -h|--help) die_usage ;;
        *) die_usage ;;
    esac
    shift
done
[ -n "$DEVBOX" ] && [ -n "$REPO" ] || die_usage
case "$REPO" in *" "*) echo "ERROR: repo path must not contain spaces" >&2; exit 2 ;; esac
if [ -n "$SRC" ]; then
    [ -d "$SRC/.git" ] || [ -d "$SRC" ] || { echo "ERROR: --src is not a directory: $SRC" >&2; exit 2; }
    git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1 || { echo "ERROR: --src is not a git working copy" >&2; exit 2; }
fi
if [ "$CRED" -eq 1 ] && [ -z "$SRC" ]; then echo "ERROR: --credential-from-local requires --src" >&2; exit 2; fi
if [ "$PROBE" -eq 1 ] && [ -z "$BRANCH" ]; then BRANCH="migration-probe-$(date -u +%Y%m%d-%H%M%S)"; fi

TMPF=$(mktemp /tmp/git_access.XXXXXX)
trap 'rm -f "$TMPF" "$TMPF.cred"' EXIT

# ---- devbox reachable and has python3 (exit 3 otherwise, loud)
if ! out=$(ssh_run "$DEVBOX" 'command -v python3 >/dev/null 2>&1 && echo PYTHON3_OK' </dev/null 2>"$TMPF"); then
    echo "NOT PROVEN: ssh did not answer for $DEVBOX: $(head -c 200 "$TMPF")" >&2; exit 3
fi
[ "$out" = "PYTHON3_OK" ] || { echo "NOT PROVEN: python3 not found on the devbox" >&2; exit 3; }

# ---- hosts from the remotes of the source copy
HOSTS=(); SCHEMES=(); REMOTES=(); REMUSER=()
if [ -n "$SRC" ]; then
    while IFS= read -r r; do
        [ -n "$r" ] || continue
        url=$(git -C "$SRC" remote get-url "$r")
        pair=$(printf '%s' "$url" | python3 -c '
import sys, re
u = sys.stdin.read().strip()
m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", u)
if m:
    from urllib.parse import urlparse
    p = urlparse(u)
    print(p.scheme, p.hostname or "", p.username or "")
else:
    m2 = re.match(r"^(?:([^@/]+)@)?([^:/]+):", u)
    if m2: print("ssh", m2.group(2), m2.group(1) or "")
    else: print("unknown", "", "")')
        scheme=$(printf '%s' "$pair" | awk '{print $1}')
        host=$(printf '%s' "$pair" | awk '{print $2}')
        remuser=$(printf '%s' "$pair" | awk '{print $3}')
        [ -n "$host" ] || { echo "ERROR: cannot parse the host of remote $r: (url not shown)" >&2; exit 1; }
        REMOTES+=("$r"); HOSTS+=("$host"); SCHEMES+=("$scheme"); REMUSER+=("$remuser")
    done <<EOF2
$(git -C "$SRC" remote)
EOF2
fi

if [ "$IDENT" -eq 0 ] && [ "$CRED" -eq 0 ] && [ "$FETCH" -eq 0 ] && [ "$PROBE" -eq 0 ]; then
    echo "== plan (read-only) for $DEVBOX:$REPO"
    ident=$(ssh_run "$DEVBOX" 'n=$(git config --global user.name 2>/dev/null || true); e=$(git config --global user.email 2>/dev/null || true); echo "name=$([ -n "$n" ] && echo yes || echo no) email=$([ -n "$e" ] && echo yes || echo no)"; helper=$(git config --global credential.helper 2>/dev/null || true); echo "helper=${helper:-unset}"; if [ -f "$HOME/.git-credentials" ]; then echo "store=mode $(stat -c %a "$HOME/.git-credentials" 2>/dev/null || echo ?) lines $(wc -l < "$HOME/.git-credentials" | tr -d " ")"; else echo "store=absent"; fi' </dev/null)
    printf '%s\n' "$ident" | sed 's/^/   /'
    i=0
    while [ $i -lt ${#HOSTS[@]} ]; do
        hpat=$(printf '%q' "@${HOSTS[$i]}")
        rec=$(ssh_run "$DEVBOX" "grep -c $hpat \"\$HOME/.git-credentials\" 2>/dev/null || true")
        if [ "${SCHEMES[$i]}" = "ssh" ]; then credmsg="credential: not applicable (ssh: the key is generated on the devbox and registered on the host; the script does not transfer it)"
        else credmsg="credential: would be copied from the local helper (store has a record for this host: $([ "${rec:-0}" -gt 0 ] 2>/dev/null && echo yes || echo no))"; fi
        echo "   remote ${REMOTES[$i]}: ${SCHEMES[$i]}://${HOSTS[$i]} $credmsg"
        i=$((i + 1))
    done
    echo "   actions available: --identity-from-local --credential-from-local --fetch --probe-push"
    echo "RESULT: plan (nothing written)"
    exit 0
fi

enc() { python3 -I -c 'import sys, urllib.parse; sys.stdout.write(urllib.parse.quote(sys.stdin.read(), safe=""))'; }

# ---- identity
if [ "$IDENT" -eq 1 ]; then
    name=$(git config --global user.name 2>/dev/null || true)
    email=$(git config --global user.email 2>/dev/null || true)
    if [ -z "$name" ] && [ -z "$email" ]; then
        echo "identity: unset locally (nothing to copy)"
    else
        echo "identity: name length ${#name}, email length ${#email} (values not printed)"
        script='read -r NEW_NAME
read -r NEW_EMAIL
cur_n=$(git config --global user.name 2>/dev/null || true)
cur_e=$(git config --global user.email 2>/dev/null || true)
res_n="unset locally"
if [ -n "$NEW_NAME" ]; then
  if [ -z "$cur_n" ]; then git config --global user.name "$NEW_NAME"; res_n="set"
  elif [ "$cur_n" = "$NEW_NAME" ]; then res_n="same"
  else res_n="kept: different on the devbox (WARN: the operator decides)"; fi
fi
res_e="unset locally"
if [ -n "$NEW_EMAIL" ]; then
  if [ -z "$cur_e" ]; then git config --global user.email "$NEW_EMAIL"; res_e="set"
  elif [ "$cur_e" = "$NEW_EMAIL" ]; then res_e="same"
  else res_e="kept: different on the devbox (WARN: the operator decides)"; fi
fi
echo "user.name: $res_n"
echo "user.email: $res_e"'
        printf '%s\n%s\n' "$name" "$email" | ssh_run "$DEVBOX" "bash -c $(printf '%q' "$script")"
        echo "identity: $(printf '%s\n' "$name" "$email" | grep -c '^..*$') of 2 keys had local values"
    fi
fi

# ---- credentials
if [ "$CRED" -eq 1 ]; then
    umask 077
    : > "$TMPF.cred"
    chmod 0600 "$TMPF.cred"
    targets=(); tuser=(); tscheme=()
    i=0
    while [ $i -lt ${#HOSTS[@]} ]; do
        if [ "${SCHEMES[$i]}" = "http" ] || [ "${SCHEMES[$i]}" = "https" ]; then
            targets+=("${HOSTS[$i]}"); tuser+=("${REMUSER[$i]}"); tscheme+=("${SCHEMES[$i]}")
        elif [ "${SCHEMES[$i]}" != "ssh" ]; then
            echo "WARN: remote ${REMOTES[$i]}: unknown transport, no credential copied"; continue
        else
            echo "remote ${REMOTES[$i]}: ssh transport: the key is generated on the devbox and registered on the host; the script does not transfer it"
        fi
        i=$((i + 1))
    done
    n_http=${#targets[@]}
    if [ "$n_http" -eq 0 ]; then
        echo "STOP: no http/https hosts to take credentials for (channel choice is the operator's)" >&2
        exit 1
    fi
    # an alias is another name of the first http(s) host: the same credential is written under it
    j=0
    while [ $j -lt ${#HOST_ALIASES[@]} ]; do
        targets+=("${HOST_ALIASES[$j]}"); tuser+=(""); tscheme+=("${tscheme[0]}")
        j=$((j + 1))
    done
    base_ru=""; base_rp=""
    k=0
    while [ $k -lt ${#targets[@]} ]; do
        h=${targets[$k]}
        if [ "$k" -ge "$n_http" ]; then
            ru=$base_ru; rp=$base_rp
            echo "   host $h: another name of ${targets[0]} — the same credential is written under it"
        else
            if [ -n "${tuser[$k]}" ]; then uarg="username=${tuser[$k]}"; else uarg=""; fi
            # credential.interactive=false keeps a graphical helper from opening a dialogue of its own
            if ! resp=$(printf 'protocol=%s\nhost=%s\n%s\n\n' "${tscheme[$k]}" "$h" "$uarg" | GIT_TERMINAL_PROMPT=0 git -c credential.interactive=false credential fill 2>"$TMPF"); then
                echo "STOP: the local helper did not answer for host $h: $(head -c 120 "$TMPF")" >&2
                exit 1
            fi
            ru=$(printf '%s\n' "$resp" | sed -n 's/^username=//p')
            rp=$(printf '%s\n' "$resp" | sed -n 's/^password=//p')
            if [ -z "$ru" ] || [ -z "$rp" ]; then
                echo "STOP: no credential in the local helper for host $h (channel choice is the operator's)" >&2
                exit 1
            fi
            if [ "$k" -eq 0 ]; then base_ru=$ru; base_rp=$rp; fi
            echo "   host $h: credential taken (username length ${#ru}, password length ${#rp})"
        fi
        eu=$(printf '%s' "$ru" | enc); ep=$(printf '%s' "$rp" | enc)
        printf '%s://%s:%s@%s\n' "${tscheme[$k]}" "$eu" "$ep" "$h" >> "$TMPF.cred"
        unset ru rp eu ep
        k=$((k + 1))
    done
    unset base_ru base_rp resp
    script='import sys, os
lines = [l for l in sys.stdin.read().splitlines() if l]
path = os.path.expanduser("~/.git-credentials")
data = b""
if os.path.exists(path):
    data = open(path, "rb").read()
    os.chmod(path, 0o600)
existing = [l for l in data.decode("utf-8", "replace").splitlines() if l]
added = 0; present = 0
with open(path, "ab") as f:
    if data and not data.endswith(b"\n"):
        f.write(b"\n")   # a hand-written last line without the newline must not swallow the next one
    for l in lines:
        if l in existing:
            present += 1
        else:
            f.write((l + "\n").encode("utf-8"))
            existing.append(l)
            added += 1
print("added %d, present %d" % (added, present))'
    ssh_run "$DEVBOX" "python3 -c $(printf '%q' "$script")" < "$TMPF.cred"
    unset script
    helper=$(ssh_run "$DEVBOX" 'git config --global credential.helper 2>/dev/null || true' </dev/null)
    if [ -z "$helper" ]; then
        ssh_run "$DEVBOX" 'git config --global credential.helper store' </dev/null >/dev/null
        echo "credential.helper: set to store"
    elif [ "$helper" = "store" ]; then
        echo "credential.helper: already store"
    else
        echo "credential.helper: kept: different on the devbox (WARN: the operator decides)"
    fi
fi

# ---- fetch
if [ "$FETCH" -eq 1 ]; then
    script="cd $(printf '%q' "$REPO") || { echo 'ERROR: repo path missing on the devbox'; exit 1; }
export GIT_TERMINAL_PROMPT=0
remote=; git rev-parse --abbrev-ref '@{u}' >/dev/null 2>&1 && remote=\$(git rev-parse --abbrev-ref '@{u}' 2>/dev/null); remote=\${remote%%/*}; [ -n \"\$remote\" ] || remote=origin
t0=\$(date +%s); out=\$(timeout $(printf '%q' "$FT") git fetch \"\$remote\" 2>&1); rc=\$?
echo \"fetch: remote \$remote, rc=\$rc in \$(( \$(date +%s) - t0 )) s\"
printf '%s\n' \"\$out\" | sed '/^[[:space:]]*\$/d' | tail -3 | sed -E 's#//[^/@[:space:]]+(:[^/@[:space:]]+)?@#//***@#g' | sed 's/^/   | /'
if [ \"\$rc\" -eq 124 ]; then
  echo 'fetch: NOT PROVEN: did not finish within its time limit: the access is not disproved'
  exit 3
fi
[ \"\$rc\" -eq 0 ] || exit \"\$rc\"
if git rev-parse --abbrev-ref '@{u}' >/dev/null 2>&1; then
  c=\$(git rev-list --left-right --count '@{u}...HEAD')
  echo \"behind \$(printf '%s' \"\$c\" | awk '{print \$1}'), ahead \$(printf '%s' \"\$c\" | awk '{print \$2}')\"
else
  echo 'no upstream'
fi
nb=\$(git for-each-ref --format='%(upstream)' refs/heads | grep -c '^\$' || true)
echo \"branches without upstream: \$nb\""
    rc=0
    ssh_run "$DEVBOX" "bash -c $(printf '%q' "$script")" || rc=$?
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 3 ]; then
        echo "RESULT: NOT PROVEN: the fetch did not finish within $FT s; raise the limit with --fetch-timeout and repeat" >&2
        exit 3
    elif [ "$rc" -eq 255 ]; then
        echo "RESULT: NOT PROVEN: ssh did not answer for $DEVBOX" >&2
        exit 3
    elif [ "$rc" -ne 0 ]; then
        echo "RESULT: FAILED: git fetch ended with rc=$rc" >&2
        exit 1
    else
        echo "fetch: OK"
    fi
fi

# ---- probe push (operator's decision)
if [ "$PROBE" -eq 1 ]; then
    echo "NOTE: creates and deletes branch $BRANCH on the server"
    script="cd $(printf '%q' "$REPO") || { echo 'ERROR: repo path missing on the devbox'; exit 1; }
export GIT_TERMINAL_PROMPT=0
remote=; git rev-parse --abbrev-ref '@{u}' >/dev/null 2>&1 && remote=\$(git rev-parse --abbrev-ref '@{u}' 2>/dev/null); remote=\${remote%%/*}; [ -n \"\$remote\" ] || remote=origin
git push \"\$remote\" HEAD:refs/heads/$(printf '%q' "$BRANCH"); rc1=\$?
echo \"push rc=\$rc1\"
git push \"\$remote\" :refs/heads/$(printf '%q' "$BRANCH"); rc2=\$?
echo \"delete rc=\$rc2\"
[ \$rc1 -eq 0 ] && [ \$rc2 -eq 0 ]"
    if ssh_run "$DEVBOX" "bash -c $(printf '%q' "$script")"; then
        echo "probe-push: OK (branch created and deleted)"
    else
        echo "FAILED: probe-push did not complete cleanly" >&2
        exit 1
    fi
fi
exit 0
