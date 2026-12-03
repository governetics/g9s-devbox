#!/bin/bash
# g9s-devbox git write smoke (P2).
#
# Standalone explicit script: proves the full local git write path in a
# FRESH throwaway workspace (mktemp -d, never an existing directory).
# It is NOT called by devbox-remote-probe and never touches anything
# outside the workspace it creates.
#
# What it does: create a new workspace under the workspaces root, write a
# deterministic file and a .vscode/settings.json with files.autoSave=off,
# git init, set a REPO-LOCAL test identity, commit, and read back the
# commit hash (rev-parse HEAD vs log -1 --format=%H) and the tracked file
# list.
#
# Hard limits: runs ONLY under a non-root user (a root run is refused
# BEFORE anything is created — a root-owned workspace inside the
# persistent tree would defeat the ownership model); no remotes (verified
# by an explicit `git remote` readback, not assumed), no push/fetch/clone,
# no deletes, no --global config — the smoke can never reach outside the
# workspace it just created or mutate existing data (mktemp refuses
# existing names; every failing branch leaves the workspace in place for
# inspection).
#
# Usage: devbox-git-smoke [--root PATH]
#   --root PATH  workspaces root override (unit-test surface); the default
#                is the persistent workspaces root /var/lib/devbox/workspaces
# Exit codes: 0 = RESULT: PASS; 1 = RESULT: FAIL. The output always ends
# with the workspace path, the HEAD hash and a RESULT marker.

set -u

WORKSPACES_ROOT=/var/lib/devbox/workspaces

fail() { echo "devbox-git-smoke: FAIL: $*"; echo "RESULT: FAIL"; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root)
      [ "$#" -ge 2 ] || fail "--root requires a path argument"
      WORKSPACES_ROOT=$2
      shift 2
      ;;
    *) fail "unknown argument: $1 (supported: --root PATH)" ;;
  esac
done

command -v git > /dev/null 2>&1 || fail "git not found in PATH"
# Non-root gate BEFORE any creation (mktemp included).
command -v id > /dev/null 2>&1 \
  || fail "id(1) not found; cannot verify non-root execution"
[ "$(id -u)" -ne 0 ] || fail "git smoke must not run as root (run it under dev)"

[ -d "$WORKSPACES_ROOT" ] || fail "workspaces root is not a directory: $WORKSPACES_ROOT"
[ -w "$WORKSPACES_ROOT" ] || fail "workspaces root is not writable: $WORKSPACES_ROOT"

# A fresh, never-existing directory: mktemp refuses to overwrite anything.
ws=$(mktemp -d "$WORKSPACES_ROOT/devbox-git-smoke-XXXXXX") \
  || fail "mktemp failed under $WORKSPACES_ROOT"

# Deterministic content: fixed bytes, no timestamps — two smoke runs
# produce identical trees (only commit hashes differ, via commit time).
cat > "$ws/devbox-git-smoke.txt" <<'EOF'
g9s-devbox git smoke: deterministic write, git init, repo-local identity,
commit, HEAD readback. No remotes, no push, no deletes,
no global config changes.
EOF
mkdir "$ws/.vscode" || fail "cannot create $ws/.vscode"
printf '{\n  "files.autoSave": "off"\n}\n' > "$ws/.vscode/settings.json"

git -C "$ws" init -q || fail "git init failed in $ws"
# Repo-local test identity only: the default scope of `git config` inside
# a repository is --local; --global is never used.
git -C "$ws" config user.name "devbox-git-smoke" || fail "repo-local user.name failed"
git -C "$ws" config user.email "devbox-git-smoke@invalid" || fail "repo-local user.email failed"

git -C "$ws" add devbox-git-smoke.txt .vscode/settings.json \
  || fail "git add failed in $ws"
git -C "$ws" commit -q -m "devbox git smoke (deterministic content)" \
  || fail "git commit failed in $ws"

# Readbacks: HEAD by two independent commands, tracked files, settings.
head=$(git -C "$ws" rev-parse HEAD) || fail "rev-parse HEAD failed"
[ -n "$head" ] || fail "rev-parse HEAD returned an empty hash"
head_again=$(git -C "$ws" log -1 --format=%H) || fail "log -1 --format=%H failed"
[ "$head" = "$head_again" ] || fail "HEAD mismatch: rev-parse=$head log=$head_again"

tracked=$(git -C "$ws" ls-files) || fail "ls-files failed"
printf '%s\n' "$tracked" | grep -qxF "devbox-git-smoke.txt" \
  || fail "deterministic file is not tracked"
printf '%s\n' "$tracked" | grep -qxF ".vscode/settings.json" \
  || fail ".vscode/settings.json is not tracked"
grep -q '"files.autoSave": "off"' "$ws/.vscode/settings.json" \
  || fail "files.autoSave=off not found in the written settings"

# No-remotes is VERIFIED, not assumed: a fresh workspace must carry none.
remotes=$(git -C "$ws" remote) || fail "git remote readback failed"
[ -z "$remotes" ] || fail "unexpected remotes in the smoke workspace: $remotes"

echo "workspace: $ws"
echo "head: $head"
echo "RESULT: PASS"
exit 0
