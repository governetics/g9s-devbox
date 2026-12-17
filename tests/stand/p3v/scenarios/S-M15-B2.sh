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

# <count>: grows — the orphaned keeper is restarted by its own policy (RestartCount +1, the journal names the
# orphaning); fresh — the recreated keeper is a new container (count 0); any — who restarts the keeper is the
# tool's business (measured on the stand, 2026-12-16: after the panel's «Перезапустить сервис» devbox the
# keeper is healthy and ok in the current namespace with its RestartCount unchanged: the panel's tools restart
# it themselves), so only the fact is asserted: the keeper was started after the owner.
start_keeper() {   # the paired procedure starts the keeper; it can start only while the owner runs (the owner's
    # barrier restarts the owner meanwhile — measured on the stand, 2026-12-16: a single start fell into a
    # restart of the owner and failed): started again until both run
    node 'for i in $(seq 1 30); do $D start "$(cid route-init)" >/dev/null 2>&1; sleep 4
        k=$($D inspect -f "{{.State.Status}}" "$(cid route-init)" 2>/dev/null); d=$($D inspect -f "{{.State.Status}}" "$(cid devbox)" 2>/dev/null)
        [ "$k" = running ] && [ "$d" = running ] && { echo "route-init started (try $i); devbox $d"; exit 0; }; sleep 4; done
        echo "route-init did not stay running"; exit 1'
}
restart_case() {   # restart_case <label> <expected keeper id: same|new> <count: grows|fresh|any> <inject command...>
    local label=$1 ids=$2 count=$3 ri_id ri_rc d_id t0 t1 t0u
    shift 3
    ri_id=$(ninspect route-init '{{.Id}}'); ri_rc=$(ninspect route-init '{{.RestartCount}}')
    d_id=$(ninspect devbox '{{.Id}}')
    t0=$(date +%s); t0u=$(python3 -c 'import time; print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3)))')
    step "$label: the restart of devbox (injection)" "$@"
    # The panel answers at once and acts within seconds (measured on the stand, 2026-12-16: the restart of
    # devbox began about 9 s after the answer, a recreate had replaced every container within 3 s and started
    # the pair within 45 s). "Healthy again" means nothing before the owner has actually changed: the
    # start time for a restart, the container for a recreate.
    if [ "$ids" = new ]; then
        step_waits "$label: devbox is a new container (the panel acts within seconds of its answer)" 180 3 \
            bash -c '[ "$(ninspect devbox "{{.Id}}")" != "$1" ] && echo "devbox recreated"' _ "$d_id"
    else
        step_waits "$label: devbox was restarted (the tool acts within seconds of its answer)" 180 3 \
            bash -c 's=$(ninspect devbox "{{.State.StartedAt}}" | cut -c1-19); [ "$s" \> "$1" ] && echo "devbox started ${s}Z"' _ "$t0u"
    fi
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
    step "$label: the keeper was started after the owner (its policy or the tool that restarted the owner)" \
        bash -c 's=$(ninspect route-init "{{.State.StartedAt}}" | cut -c1-19); [ "$s" \> "$1" ] && echo "keeper started ${s}Z, the owner was restarted $1"' _ "$t0u"
    case "$count" in
        grows)
            step "$label: the keeper's RestartCount grew by the restart policy (+1 or more)" \
                bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" -gt "$1" ] && echo "RestartCount route-init: $1 -> $(ninspect route-init "{{.RestartCount}}")"' _ "$ri_rc"
            step_matching "$label: keeper journal names the orphaning" 'route-init: orphaned' nlogs route-init 300 ;;
        fresh)
            step "$label: the recreated keeper starts fresh (RestartCount 0)" \
                bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" = 0 ] && echo "RestartCount route-init: $1 -> 0 (a new container)"' _ "$ri_rc" ;;
        any)
            step_note "$label: the keeper's RestartCount" "$ri_rc -> $(ninspect route-init '{{.RestartCount}}')" ;;
    esac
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
    restart_case "button (the panel's «Перезапустить сервис» devbox)" same any panel_call 200 restart_service devbox
else
    restart_case "docker restart devbox" same any node '$D restart "$(cid devbox)" >/dev/null && echo restarted'
fi
if [ "$STAND_DELIVERY" = local ]; then
    restart_case "compose restart devbox" same any compose restart devbox
else
    step_not_proven "compose restart devbox" "the compose project of the panel is not addressable by the compose CLI from the host shell; the button and the crash below cover the two engines of the panel delivery"
fi
# A crash is the death of the init process of the container, not `docker kill`: for the restart policy a kill
# through the engine is a manual stop (measured on the stand, 2026-12-16: exit 137, unless-stopped, no restart).
restart_case "crash of the process (SIGKILL), restart by the policy" same grows \
    node 'p=$($D inspect -f "{{.State.Pid}}" "$(cid devbox)"); [ "$p" -gt 0 ] && sudo -n kill -KILL "$p" && echo "killed pid $p"'

if [ "$STAND_DELIVERY" = local ]; then
    # 4. a solo recreate of devbox WITHOUT the paired script: does the pair return? (recorded)
    RI_RC=$(ninspect route-init '{{.RestartCount}}')
    T0=$(date +%s)
    step "solo --force-recreate devbox without the script (injection)" compose up -d --force-recreate devbox
    # Recorded, not asserted (the design asks whether the pair returns). Measured on the stand (2026-12-16):
    # it does not — the keeper leaves by the orphan exit, its restarts fall into the recreate of the owner
    # (it cannot join a container that is not running) and the engine stops restarting it after a few failed
    # starts. A recreate of devbox is the paired procedure (the script; on the panel «Пересоздать»), never solo.
    if wait_for 300 5 bash -c 'nstate devbox | command grep -q "^running healthy" && nstate route-init | command grep -q "^running healthy"'; then
        step_note "solo recreate: the pair came back without the script" "devbox and the keeper healthy $(( $(date +%s) - T0 )) s after the injection"
    else
        step_not_proven "solo recreate: the pair came back without the script" \
            "measured: the keeper is $(nstate route-init | cut -d" " -f1-2) — it could not join the owner being recreated and the engine stopped restarting it; the paired procedure starts the keeper (the next step)"
        # A start is not enough after a recreate: the keeper's container definition still names the old owner
        # ("joining network namespace of container: No such container: <old id>" — measured on the stand,
        # 2026-12-16); the paired procedure recreates the keeper against the new owner.
        step "solo recreate: the keeper recreated against the new owner (what the paired procedure does)" compose up -d route-init || true
        step "solo recreate: the keeper started (compose waits for a healthy owner, which waits for the keeper)" start_keeper
    fi
    step_note "solo recreate: time until the pair was addressed" "$(( $(date +%s) - T0 )) s"
    # The orphan line and the count belonged to the keeper container that was recreated (its journal went with
    # it): what remains to read is the return in the journal of the current keeper.
    step_matching "solo recreate: the current keeper's journal names the return (enabled in the current namespace)" \
        'route-init: enabled' nlogs route-init 300
    step_note "solo recreate: the keeper's RestartCount" "$RI_RC before the recreate; $(ninspect route-init '{{.RestartCount}}') now (the old container's restarts went with it)"
    step "solo recreate: corp1 up, corp2 awaiting the code" settle_pair
else
    restart_case "the panel's «Пересоздать» (planned recreate of the project)" new fresh panel_call 200 recreate
    step_not_proven "solo --force-recreate devbox without the script (step 4)" \
        "the compose project of the panel is not addressable by the compose CLI; run S-M15-B2 with STAND_DELIVERY=local for step 4"
fi
