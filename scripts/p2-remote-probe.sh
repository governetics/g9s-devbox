#!/bin/bash
# g9s-devbox remote read-only probe (P2, Amendment A-2).
#
# Operator-visible, strictly read-only environment probe for the devbox
# container. Run MANUALLY under `dev` — usually in the remote VS Code
# integrated terminal.
#
# Contract (Amendment A-2): agent software is client/vendor-managed. The
# probe pins NO versions and treats NO update-off contract as a pass
# condition — the opposite: it FAILS when a stale update-off contract
# survives in the container. Missing-CLI presence semantics are split by
# tool (see the two version checks): opencode absence is NOT_PROVEN
# (discovery unprovable), claude absence is an informational ABSENT line
# (optional standalone) — never FAIL and never NOT_PROVEN.
#
# Checks:
#   id            — non-root AND exactly the dev user;
#   home          — HOME exactly the persistent dev home;
#   git-version   — `git --version` round-trip;
#   update-blockers — FAIL when /etc/claude-code/managed-settings.json
#                   exists, when /etc/opencode/opencode.json exists, or
#                   when an update-off env gate (OPENCODE_DISABLE_AUTOUPDATE,
#                   DISABLE_AUTOUPDATER, DISABLE_UPDATES) carries an
#                   enabling value (1/true, case-insensitive; 0/false is
#                   the documented off state and is not a finding): the
#                   image must ship no update-off contracts. Every fired
#                   blocker is named separately in the output; gate values
#                   are never printed;
#   claude-version — the standalone is OPTIONAL (A-2 (2)): the extension
#                   bundles its own CLI and the node-address installer is
#                   blocked by region, so an operator may legitimately
#                   live without it. ABSENT on PATH is an informational
#                   line that touches no counter ("ABSENT: not on PATH
#                   (optional standalone; the extension bundles its own
#                   CLI)") — otherwise a healthy no-standalone system
#                   would answer NOT_PROVEN forever. Present: a bare
#                   `--version` under timeout must exit 0 with non-empty
#                   output — the version string is printed as-is and
#                   never compared to a pin;
#   opencode-version — the extension resolves its CLI through the shell
#                   PATH, so without the binary its discovery cannot be
#                   proven: NOT_PROVEN ("not on PATH (one-time install
#                   pending)"). Present: the same bare `--version`
#                   contract;
#   code-cli / code-version / code-extensions — the CLI is reported
#                   symmetrically: found on PATH -> `code-cli: PASS` (the
#                   path itself is never printed), then `code --version`
#                   and `code --list-extensions --show-versions`;
#                   NOT_PROVEN before the first desktop Remote-SSH
#                   connect (the expected pre-connect state, not an
#                   error).
#
# Never runs: claude/opencode without the version flag, doctor, TUI,
# auth/login, LLM requests, git mutations, installs, or undocumented
# product paths. Never writes to disk. Never prints secrets or the whole
# environment: only the specific named values above.
#
# Test hook: DEVBOX_PROBE_SYSTEM_ETC repoints the /etc base of the two
# file-blocker paths for host-side behavioral tests of this script (the
# operator run always uses the default /etc). The hook is honest by
# construction: it can prove a FAIL (a blocker found under the
# overridden root) but it can never manufacture a PASS — with an
# override in effect (value != /etc), an absent blocker is NOT_PROVEN
# ("system path overridden by a test hook"), so a real PASS is only
# ever produced against the default /etc.
#
# Exit codes: 0 = RESULT: PASS (all checks PASS); 1 = RESULT: FAIL (at
# least one FAIL); 2 = RESULT: NOT_PROVEN (no FAIL, at least one
# NOT_PROVEN).

set -u

# Identity contract: the probe runs under the unprivileged dev user in
# the persistent dev home.
EXPECTED_DEV_USER=dev
EXPECTED_HOME=/var/lib/devbox/home
# System /etc base of the two update-off blocker paths (image layer).
# DEVBOX_PROBE_SYSTEM_ETC is a host-side unit-test hook only (see
# header): an override can prove a FAIL below but never a PASS.
SYSTEM_ETC=${DEVBOX_PROBE_SYSTEM_ETC:-/etc}
CLAUDE_MANAGED_SETTINGS=$SYSTEM_ETC/claude-code/managed-settings.json
OPENCODE_MANAGED_CONFIG=$SYSTEM_ETC/opencode/opencode.json
if [ "$SYSTEM_ETC" = "/etc" ]; then
  OVERRIDE_ACTIVE=0
else
  OVERRIDE_ACTIVE=1
fi
CMD_TIMEOUT_SECS=30

pass=0 fails=0 not_proven=0

report() {
  # report <check-name> <PASS|FAIL|NOT_PROVEN|ABSENT> <detail>; ABSENT is
  # informational only and never touches the counters.
  echo "$1: $2: $3"
  case "$2" in
    PASS) pass=$((pass + 1)) ;;
    FAIL) fails=$((fails + 1)) ;;
    NOT_PROVEN) not_proven=$((not_proven + 1)) ;;
    ABSENT) : ;;
    *) echo "$1: internal error: unknown status '$2'"; fails=$((fails + 1)) ;;
  esac
}

# Bound version commands when timeout(1) exists; the real rc is always
# checked by the caller (a timeout kill is a FAIL, never a masked pass).
run_with_timeout() {
  if command -v timeout > /dev/null 2>&1; then
    timeout "$CMD_TIMEOUT_SECS" "$@"
  else
    "$@"
  fi
}

# --- identity and basic environment ---------------------------------------

if command -v id > /dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ]; then
    report id FAIL "probe must run as dev, got uid 0 (root)"
  elif [ "$(id -un)" = "$EXPECTED_DEV_USER" ]; then
    report id PASS "$(id)"
  else
    report id FAIL "probe must run as $EXPECTED_DEV_USER, got '$(id -un)'"
  fi
else
  report id FAIL "id(1) not found"
fi

if [ "${HOME-}" = "$EXPECTED_HOME" ]; then
  report home PASS "HOME=$HOME"
else
  report home FAIL "HOME must be exactly $EXPECTED_HOME, got '${HOME-}'"
fi

# --- git -------------------------------------------------------------------

if command -v git > /dev/null 2>&1; then
  git_out=$(run_with_timeout git --version 2>&1)
  git_rc=$?
  if [ "$git_rc" -eq 0 ] && [ -n "$git_out" ]; then
    report git-version PASS "$git_out"
  else
    report git-version FAIL "git --version failed (rc=$git_rc)"
  fi
else
  report git-version FAIL "git not found in PATH"
fi

# --- update-blockers: the image must ship NO update-off contracts ----------

# Update-off env gates fire only on their ENABLING values (1/true,
# case-insensitive) per vendor documentation; 0/false is the documented
# off state and is not a finding. Gate values are never printed — only
# the fired gate's NAME.
gate_fires() {
  # gate_fires <value>
  local v
  v=$(printf '%s' "${1-}" | tr '[:upper:]' '[:lower:]')
  [ "$v" = "1" ] || [ "$v" = "true" ]
}

blockers=""
if [ -e "$CLAUDE_MANAGED_SETTINGS" ]; then
  blockers="$blockers claude-code/managed-settings.json exists ($CLAUDE_MANAGED_SETTINGS);"
fi
if [ -e "$OPENCODE_MANAGED_CONFIG" ]; then
  blockers="$blockers opencode/opencode.json exists ($OPENCODE_MANAGED_CONFIG);"
fi
for gate in OPENCODE_DISABLE_AUTOUPDATE DISABLE_AUTOUPDATER DISABLE_UPDATES; do
  # ${!gate-}: indirect read that tolerates unset names under set -u.
  if gate_fires "${!gate-}"; then
    blockers="$blockers $gate gate is enabled;"
  fi
done
if [ -n "$blockers" ]; then
  report update-blockers FAIL "stale update-off contract(s):$blockers the image must ship none"
elif [ "$OVERRIDE_ACTIVE" -eq 1 ]; then
  # Test-hook honesty (see header): an override can prove a FAIL above
  # but can never manufacture a PASS — absence under an overridden root
  # is NOT_PROVEN, never PASS.
  report update-blockers NOT_PROVEN "system path overridden by a test hook: no blocker found under $SYSTEM_ETC; a real PASS requires the default /etc"
else
  report update-blockers PASS "no claude-code/managed-settings.json, no opencode/opencode.json, no enabled update-off env gate"
fi

# --- agent CLIs: presence + bare --version round-trip -----------------------

check_agent_cli() {
  # check_agent_cli <check-name> <binary> <absent-status>
  # Client/vendor-managed CLI: only presence and a bare `--version`
  # round-trip are contractual; the exact version is NOT (Amendment A-2).
  # Absence semantics differ by tool (see header): opencode absence is
  # NOT_PROVEN — the extension resolves its CLI via the shell PATH, so
  # its discovery stays unproven; claude absence is informational ABSENT —
  # the standalone is optional (the extension bundles its own CLI).
  name=$1 bin=$2 absent_status=$3
  if ! command -v "$bin" > /dev/null 2>&1; then
    if [ "$absent_status" = "ABSENT" ]; then
      report "$name" ABSENT "not on PATH (optional standalone; the extension bundles its own CLI)"
    else
      report "$name" NOT_PROVEN "not on PATH (one-time install pending)"
    fi
    return
  fi
  out=$(run_with_timeout "$bin" --version 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ]; then
    report "$name" FAIL "$bin --version failed (rc=$rc): $out"
  elif [ -n "$out" ]; then
    report "$name" PASS "$out"
  else
    report "$name" FAIL "$bin --version succeeded (rc=0) but printed nothing"
  fi
}
check_agent_cli claude-version claude ABSENT
check_agent_cli opencode-version opencode NOT_PROVEN

# --- code CLI: NOT_PROVEN until the first desktop connect -------------------

if ! command -v code > /dev/null 2>&1; then
  report code-cli NOT_PROVEN "code CLI not found in PATH (expected before the first desktop Remote-SSH connect)"
  report code-version NOT_PROVEN "skipped: no code CLI"
  report code-extensions NOT_PROVEN "skipped: no code CLI"
else
  # Symmetric presence report: the path itself is never printed.
  report code-cli PASS "code CLI found on PATH"
  code_out=$(run_with_timeout code --version 2>&1)
  code_rc=$?
  if [ "$code_rc" -eq 0 ] && [ -n "$code_out" ]; then
    report code-version PASS "$code_out"
  else
    report code-version FAIL "code --version failed (rc=$code_rc): $code_out"
  fi
  ext_out=$(run_with_timeout code --list-extensions --show-versions 2>&1)
  ext_rc=$?
  if [ "$ext_rc" -eq 0 ]; then
    report code-extensions PASS "$ext_out"
  else
    report code-extensions FAIL "code --list-extensions --show-versions failed (rc=$ext_rc): $ext_out"
  fi
fi

# --- summary ----------------------------------------------------------------

echo "----"
echo "summary: pass=$pass fail=$fails not_proven=$not_proven"
if [ "$fails" -gt 0 ]; then
  echo "RESULT: FAIL"
  exit 1
fi
if [ "$not_proven" -gt 0 ]; then
  echo "RESULT: NOT_PROVEN"
  exit 2
fi
echo "RESULT: PASS"
exit 0
