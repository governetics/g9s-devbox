#!/bin/bash
# S-M15-B2 — A restart of devbox by every way an operator or the engine can
# do it: the panel's "Перезапустить сервис" (Path A) or `docker restart`;
# `compose restart devbox`; a crash of the process with the restart policy
# (Path A: the panel's "Пересоздать" instead); step 4: a solo
# `--force-recreate devbox` WITHOUT the script. In each: the time until
# sshd, the keeper's id unchanged, its RestartCount +1, status ok, the row
# "applied + degraded by the code". Step 4 records whether the pair returns.
# Amendment A-5 (4) to D-004; design/62-route-init-keeper.md §8;
# 65-tests-and-stand-a2.md §1 (S-M15-B2). Delivery: both (step 4: local).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

cleanup() { [ "$STAND_DELIVERY" = panel ] && panel_fini; return 0; }

settle_pair() {   # settle_pair: devbox healthy, keeper healthy and ok, corp1 up, corp2 awaiting the code
    wait_for 300 5 bash -c '
        nstate devbox | command grep -q "^running healthy" && nstate route-init | command grep -q "^running healthy" \
        && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
        && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\"" \
        && nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\""'
}

restart_case() {   # restart_case <label> <expected keeper id: same|new> <inject command...>
    local label=$1 ids=$2 ri_id ri_rc t0 t1
    shift 2
    ri_id=$(ninspect route-init '{{.Id}}'); ri_rc=$(ninspect route-init '{{.RestartCount}}')
    t0=$(date +%s)
    step "$label: the restart of devbox (injection)" "$@"
    step_waits "$label: devbox healthy again (sshd answers)" 300 5 bash -c 'nstate devbox | command grep -q "^running healthy"'
    t1=$(date +%s)
    step_note "$label: time until devbox was healthy" "$((t1 - t0)) s (wall clock, polling every 5 s)"
    if [ "$ids" = same ]; then
        step "$label: the keeper is the same container" bash -c '[ "$(ninspect route-init "{{.Id}}")" = "$1" ] && echo "route-init id unchanged"' _ "$ri_id"
    else
        step_note "$label: the keeper's container" "id before $ri_id, after $(ninspect route-init '{{.Id}}')"
    fi
    step_waits "$label: the keeper is healthy and ok" 240 5 \
        bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
    step "$label: the keeper's RestartCount grew by the restart policy (+1 or more)" \
        bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" -gt "$1" ] && echo "RestartCount route-init: $1 -> $(ninspect route-init "{{.RestartCount}}")"' _ "$ri_rc"
    step_matching "$label: keeper journal names the orphaning" 'route-init: orphaned' nlogs route-init 300
    if [ "$STAND_DELIVERY" = panel ]; then
        step "$label: row applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
    fi
    step "$label: corp1 up, corp2 awaiting the code" settle_pair
}

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M15-B2 \
    "devbox restarted by the panel button / docker restart, by compose restart and by a crash with the policy: the pair returns without a human (keeper id unchanged, RestartCount +1, status ok); a solo --force-recreate without the script is recorded" \
    "Amendment A-5 (4) to D-004; 62-route-init-keeper.md section 8; 65-tests-and-stand-a2.md section 1 (S-M15-B2)"

precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the pair is up (keeper ok, corp1 up, corp2 awaiting the code)" settle_pair
evidence before.txt node svcs

if [ "$STAND_DELIVERY" = panel ]; then
    restart_case "button (the panel's «Перезапустить сервис» devbox)" same panel_call 200 restart_service devbox
else
    restart_case "docker restart devbox" same node '$D restart "$(cid devbox)" >/dev/null && echo restarted'
fi
if [ "$STAND_DELIVERY" = local ]; then
    restart_case "compose restart devbox" same compose restart devbox
else
    step_not_proven "compose restart devbox" "the compose project of the panel is not addressable by the compose CLI from the host shell; the button and the crash below cover the two engines of the panel delivery"
fi
restart_case "crash of the process (SIGKILL), restart by the policy" same node '$D kill --signal=KILL "$(cid devbox)" && echo killed'

if [ "$STAND_DELIVERY" = local ]; then
    # 4. a solo recreate of devbox WITHOUT the paired script: does the pair return? (recorded)
    RI_RC=$(ninspect route-init '{{.RestartCount}}')
    T0=$(date +%s)
    step "solo --force-recreate devbox without the script (injection)" compose up -d --force-recreate devbox
    step_waits "solo recreate: devbox healthy again" 300 5 bash -c 'nstate devbox | command grep -q "^running healthy"'
    step_note "solo recreate: time until devbox was healthy" "$(( $(date +%s) - T0 )) s"
    step_waits "solo recreate: the keeper returned (healthy, ok) — the pair came back without the script" 240 5 \
        bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
    step_matching "solo recreate: keeper journal names the orphaning and the return" 'route-init: orphaned' nlogs route-init 300
    step "solo recreate: the keeper's RestartCount grew (exit 3, restart by the policy)" \
        bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" -gt "$1" ] && echo "RestartCount route-init: $1 -> $(ninspect route-init "{{.RestartCount}}")"' _ "$RI_RC"
    step "solo recreate: corp1 up, corp2 awaiting the code" settle_pair
else
    restart_case "the panel's «Пересоздать» (planned recreate of the project)" new panel_call 200 recreate
    step_not_proven "solo --force-recreate devbox without the script (step 4)" \
        "the compose project of the panel is not addressable by the compose CLI; run S-M15-B2 with STAND_DELIVERY=local for step 4"
fi
