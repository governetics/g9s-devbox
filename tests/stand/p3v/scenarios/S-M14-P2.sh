#!/bin/bash
# S-M14-P2 — An invalid set on the Path A stand: the containers refuse BEFORE
# the driver and mihomo start, and the refusal is visible on the project row
# (degraded / container_unhealthy, init-failed); the restored set recovers
# through "Перезапустить сервис". Separately (RB-A2-02): an erased credential
# value and a manifest with a syntax error are visible too.
# Amendment A-6 (3) to D-004; RB-A2-02 (design/66-review-deltas-a2.md);
# design/65-tests-and-stand-a2.md §1. Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M14-P2 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/g9s-p3v-p2.XXXXXX") || exit 2
BAD=$TMPD/corp2-v025.yaml
BROKEN=$TMPD/corp1-broken.yaml

push() {   # push (--manifest <id>=<path> | --auth <id>=<path> | --driver-config <id>=<path>)...
    # shellcheck disable=SC2086
    python3 "$STAND_DIR/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" \
        --token-file "$TOKEN_FILE" --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} "$@"
}

procs_matching() {   # procs_matching <service> <glob>: processes of the container whose command line matches the glob
    nexec "$1" sh -c 'n=0; for f in /proc/[0-9]*/cmdline; do c=$(tr "\\000" " " <"$f" 2>/dev/null) || continue; case $c in *$1*) n=$((n + 1));; esac; done; echo "$n"' sh "$2"
}

no_driver_processes() {   # no_driver_processes <service>: neither mihomo nor a driver process runs in the sidecar
    [ "$(procs_matching "$1" '*mihomo*')" = 0 ] && [ "$(procs_matching "$1" '*dummy_driver*')" = 0 ] \
        && [ "$(procs_matching "$1" '*openvpn*')" = 0 ] && echo "no mihomo, no driver process in $1"
}
# The journal of the service's last run: everything after its last start (the manifest-source lines open a run).
last_run() { nlogs "${1:-devbox}" 300 | awk '/manifest-source:/{buf=""} {buf = buf $0 "\n"} END {printf "%s", buf}'; }
# A service in a crash loop (init-failed: the restart policy repeats it) leaves no moment to exec into (measured on
# the stand, 2026-12-16: "container … is restarting"): what it never started is read from its journal.
nothing_started() {   # nothing_started <service>: since the last refusal of the sidecar nothing was started
    # (the marker of a run is printed once per container: a crash loop is one container, many refusals)
    local out; out=$(nlogs "$1" 300 | awk '/FATAL /{buf=""} {buf = buf $0 "\n"} END {printf "%s", buf}')
    printf '%s\n' "$out" | command grep -q 'FATAL ' && ! printf '%s\n' "$out" | command grep -Eq 'driver started: pid|front listening on' \
        && echo "the last run of $1 refused (FATAL) and started no driver and no front"
}

cleanup() {
    # The stand is left with a valid set whatever happened (no deploy here).
    manifest_push corp1 corp2 >/dev/null 2>&1
    [ -n "${CRED:-}" ] && push --auth "corpcred=$STAND_PA_CRED_AUTH" >/dev/null 2>&1
    panel_fini
    rm -rf "$TMPD"
}

state_is() {   # state_is <service> <state> [reason]: the sidecar's state.json names the state (and the reason)
    # init-failed ends the container and the restart policy repeats it (measured on the stand, 2026-12-16:
    # `docker exec` finds a restarting container): the refusal is read from the journal of the service.
    if [ "$2" = init-failed ]; then
        nlogs "$1" 80 | command grep -Eq "FATAL ${3:-init-failed}: "
    elif [ -n "${3:-}" ]; then
        nexec "$1" cat /run/g9s-vpn/state.json | command grep -Eq "\"reason\": \"$3\".*\"state\": \"$2\""
    else
        nexec "$1" cat /run/g9s-vpn/state.json | command grep -Eq "\"state\": \"$2\""
    fi
}

panel_init
scenario_begin S-M14-P2 \
    "an invalid set refuses the containers before the driver and mihomo; the refusal is on the project row; the restored set recovers by the panel's restart; erased credentials and a broken manifest are visible too" \
    "Amendment A-6 (3) to D-004; RB-A2-02; 65-tests-and-stand-a2.md section 1 (S-M14-P2)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the stand project is deployed (row exists)" bash -c '[ "$(row | j "len(d)")" = 1 ]'
# The generation is read from what runs, never from the default template of the stand env: the row may be on
# the credentials generation while STAND_PA_TEMPLATE still names the two-profile one (measured on the stand,
# 2026-12-17: the steps then expected corpcred healthy and waited in vain; the erase step was NOT PROVEN).
CRED=
[ -n "$(ncid vpn-corpcred)" ] && CRED=corpcred
step_note "the generation of the set" "${CRED:+with the credentials profile corpcred (unreachable by design: not running+healthy is expected)}${CRED:-two profiles, corp1 and corp2}"

# 1–2. a manifest with a V025 violation (the route of corp2 overlaps corp1) is loaded and deployed
sed 's/- 10\.254\.20\.0\/24/- 10.254.10.0\/24/' "$STAND_DIR/profiles/corp2.yaml" >"$BAD"
step_matching "the invalid manifest carries the overlapping route (V025)" '- 10\.254\.10\.0/24' cat "$BAD"
step "the loader pushes the invalid manifest blind (format only; the set is validated by the containers)" push --manifest "corp2=$BAD"
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
# The new value reaches the running containers as a file and restarts nothing (measured on the stand,
# 2026-12-16: the row stayed "degraded by waiting for the code" and the router kept serving). The set
# is validated where it is read — at the start of the router and of the sidecars; «Перезапустить
# сервис» is the operator's step (the one the recovery below uses as well).
step "«Перезапустить сервис» router (200): the new set is read at the start" panel_call 200 restart_service router
step "«Перезапустить сервис» vpn-corp1 (200)" panel_call 200 restart_service vpn-corp1
step "«Перезапустить сервис» vpn-corp2 (200)" panel_call 200 restart_service vpn-corp2
# Measured on the stand (2026-12-16): a service that crash-loops after «Перезапустить сервис» is refused by the
# agent's start watch — the row says failed / agent_deferred with apply_state deferred / start_watch_failed
# ("restarted by docker 2 time(s) within 2.1 s after start (crash loop)"), not degraded / container_unhealthy.
step_waits "row: settled; failed / agent_deferred by the crash loop of the router and both sidecars (start_watch_failed)" 300 5 \
    bash -c 'row | row_field "r[\"apply_state\"][\"status\"] == \"deferred\" and r[\"apply_state\"][\"reason\"] == \"start_watch_failed\" and r[\"verdict\"][\"sync\"] == \"in-sync\" and r[\"verdict\"][\"health\"] == \"failed\" and r[\"verdict\"][\"reason\"] == \"agent_deferred\" and $ROW_SETTLED and all(s in $ROW_BAD for s in [\"router\", \"vpn-corp1\", \"vpn-corp2\"])" | command grep -qx true'
step_matching "row: the router is named unhealthy" '(^| )router:[^ ]+( |$)' row_unhealthy
step_matching "row: vpn-corp1 is named unhealthy" '(^| )vpn-corp1:[^ ]+( |$)' row_unhealthy
step_matching "row: vpn-corp2 is named unhealthy" '(^| )vpn-corp2:[^ ]+( |$)' row_unhealthy
evidence row-invalid-set.txt row
# 4. nothing started: the router refused its boot, the sidecars are init-failed
step_matching "router journal: the boot refused the set by a named FATAL" 'router-boot: FATAL: [a-z-]+: ' nlogs router
step_matching "router journal: no mihomo was started" 'router-entrypoint: FATAL: start: router_boot.py refused the start' nlogs router
step_not_matching "router journal: no mihomo exit line (it never ran)" 'mihomo exited rc=' nlogs router
step "sidecar vpn-corp1: init-failed (manifest-set)" state_is vpn-corp1 init-failed manifest-set
step "sidecar vpn-corp2: init-failed (manifest-set)" state_is vpn-corp2 init-failed manifest-set
step "sidecar vpn-corp1: no driver and no mihomo was started (its last run refused)" nothing_started vpn-corp1
step "sidecar vpn-corp2: no driver and no mihomo was started (its last run refused)" nothing_started vpn-corp2
evidence sidecar-corp1-last-run-invalid.txt last_run vpn-corp1
evidence sidecar-corp2-last-run-invalid.txt last_run vpn-corp2

# 5. the valid manifest returns; the panel's "Перезапустить сервис" recovers the services
step "the valid manifest is pushed again" manifest_push corp2
step "row: the configure applied (no restart by itself)" wait_applied 180
step "«Перезапустить сервис» router (200)" panel_call 200 restart_service router
step "«Перезапустить сервис» vpn-corp1 (200)" panel_call 200 restart_service vpn-corp1
step "«Перезапустить сервис» vpn-corp2 (200)" panel_call 200 restart_service vpn-corp2
step "row: applied and degraded by waiting for the code again" wait_applied_degraded 300 "vpn-corp2${CRED:+ vpn-corpcred}"
step "sidecar vpn-corp1 is up" state_is vpn-corp1 up
step "sidecar vpn-corp2 awaits the code" state_is vpn-corp2 awaiting-otp
step_matching "router is healthy again" '^running healthy [0-9]+$' nstate router

# 6. separately (RB-A2-02): an erased value and a broken manifest
if [ -n "$CRED" ]; then
    printf '{"files": {"vpn-cred-corpcred-auth": {"value": ""}}}\n' >"$TMPD/erase.json"
    step "the credentials value erased (empty value accepted by :configure, 200)" panel_call 200 configure "$TMPD/erase.json"
    step "«Перезапустить сервис» vpn-corpcred (200)" panel_call 200 restart_service vpn-corpcred
    step_waits "sidecar vpn-corpcred: init-failed (credentials-missing)" 120 3 \
        state_is vpn-corpcred init-failed credentials-missing
    step "the credentials value loaded again by the loader (exit 0)" push --auth "corpcred=$STAND_PA_CRED_AUTH"
else
    step_not_proven "erased credentials value -> init-failed credentials-missing on the row" \
        "this generation of the set has no credentials key (dummy profiles: V055); the step runs in the generation {corp1, corp2, corpcred} — the same file channel is read by S-M20-P1 and S-M20-R2"
fi
printf 'profile: [unclosed\n' >"$BROKEN"
step "a manifest with a syntax error is pushed (the loader checks the format, not the set)" push --manifest "corp1=$BROKEN"
step "«Перезапустить сервис» vpn-corp1 (200)" panel_call 200 restart_service vpn-corp1
step_waits "sidecar vpn-corp1: init-failed (manifest-set) for the broken manifest" 120 3 \
    state_is vpn-corp1 init-failed manifest-set
step "the valid manifest of corp1 is pushed again" manifest_push corp1
step "«Перезапустить сервис» vpn-corp1 (200)" panel_call 200 restart_service vpn-corp1
step_waits "sidecar vpn-corp1 is up again" 120 3 state_is vpn-corp1 up
step "row: applied and degraded by waiting for the code (final state)" wait_applied_degraded 300 "vpn-corp2${CRED:+ vpn-corpcred}"
