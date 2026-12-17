#!/bin/bash
# S-M15-B4 — The owner does not return by the restart policy: its policy is
# set to `no` and it is stopped. The keeper notices the orphaning (links: lo
# only), exits 3, is restarted by its own policy; whether the engine then
# starts the owner is RECORDED (not assumed); the restore brings the pair
# back. Local delivery (docker on the node).
# Amendment A-5 (4) to D-004; design/62-route-init-keeper.md §5, §8;
# fact B-7; 65-tests-and-stand-a2.md §1 (S-M15-B4).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = local ] || { echo "S-M15-B4 runs against the local stand (STAND_DELIVERY=local): it changes the restart policy of the owner" >&2; exit 2; }

restore() {   # the owner's policy and the owner itself are back whatever happened
    node 'c=$(cid devbox); [ -n "$c" ] && { $D update --restart=unless-stopped "$c" >/dev/null; $D start "$c" >/dev/null; }; true' >/dev/null 2>&1
}
cleanup() { restore; }

start_keeper() {   # the paired procedure starts the keeper; it can start only while the owner runs (the owner's
    # barrier restarts the owner meanwhile — measured on the stand, 2026-12-16: a single start fell into a
    # restart of the owner and failed): started again until both run
    node 'for i in $(seq 1 30); do $D start "$(cid route-init)" >/dev/null 2>&1; sleep 4
        k=$($D inspect -f "{{.State.Status}}" "$(cid route-init)" 2>/dev/null); d=$($D inspect -f "{{.State.Status}}" "$(cid devbox)" 2>/dev/null)
        [ "$k" = running ] && [ "$d" = running ] && { echo "route-init started (try $i); devbox $d"; exit 0; }; sleep 4; done
        echo "route-init did not stay running"; exit 1'
}
settle_pair() {   # settle_pair: devbox healthy, keeper healthy and ok, corp1 up, corp2 awaiting the code
    wait_for 300 5 bash -c '
        nstate devbox | command grep -q "^running healthy" && nstate route-init | command grep -q "^running healthy" \
        && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
        && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\"" \
        && nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\""'
}

scenario_begin S-M15-B4 \
    "the owner does not return by the policy: the keeper notices the orphaning, exits 3, is restarted by its own policy; the engine's behaviour towards the stopped owner is recorded; the restore brings the pair back" \
    "Amendment A-5 (4) to D-004; 62-route-init-keeper.md sections 5 and 8; 65-tests-and-stand-a2.md section 1 (S-M15-B4)"

precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the pair is up (keeper ok, corp1 up, corp2 awaiting the code)" settle_pair
RI_RC=$(ninspect route-init '{{.RestartCount}}')

# 1–2. the owner's policy is `no`; the owner is stopped
step "devbox: restart policy set to no" node '$D update --restart=no "$(cid devbox)" >/dev/null && $D inspect -f "{{.HostConfig.RestartPolicy.Name}}" "$(cid devbox)"'
step "devbox stopped (the owner does not return by the policy)" node '$D stop "$(cid devbox)" >/dev/null && nstate_check=$($D inspect -f "{{.State.Status}}" "$(cid devbox)") && echo "devbox: $nstate_check"'

# 3. the keeper: exit 3, restart by its policy; the engine and the owner — recorded
step_waits "the keeper notices the orphaning (links: lo only) and exits 3" 120 3 \
    bash -c 'nlogs route-init 200 | command grep -q "route-init: orphaned: the owner replaced its network namespace (links: lo only)"'
step_waits "the keeper is restarted by its own policy (RestartCount grew)" 120 3 \
    bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" -gt "$1" ]' _ "$RI_RC"
sleep 10
step_note "does the engine start the owner with the keeper?" \
    "devbox state after the keeper's restart: $(nstate devbox); restart policy of devbox: $(ninspect devbox '{{.HostConfig.RestartPolicy.Name}}'); keeper: $(nstate route-init)"
evidence keeper-journal-owner-away.txt nlogs route-init 300

# 4. the restore: the policy is `unless-stopped` again, the owner starts, the pair settles
step "restore: restart policy unless-stopped and devbox started" node '$D update --restart=unless-stopped "$(cid devbox)" >/dev/null && $D start "$(cid devbox)" >/dev/null && echo restored'
# Measured on the stand (2026-12-16): while the owner was down the keeper was restarted by its own policy, could
# not join a container that is not running, and after a few such starts the engine stopped restarting it. The
# owner's return alone does not bring the pair back (the barrier of devbox waits, devbox dies and is restarted
# by its policy, again and again): the keeper has to be started as well — on the panel, «Перезапустить
# сервис» route-init. Both outcomes are recorded; the recovery is the step after.
if wait_for 120 5 bash -c 'nstate devbox | command grep -q "^running healthy" && nstate route-init | command grep -q "^running healthy"'; then
    step_note "the pair settled by itself after the owner's return" "keeper RestartCount $(ninspect route-init '{{.RestartCount}}'), state $(nstate route-init)"
else
    step_not_proven "the pair settles again by itself after the owner's return" \
        "measured: the keeper is $(nstate route-init | cut -d" " -f1-2) — it could not join the stopped owner and the engine stopped restarting it; start the keeper (the next step)"
fi
step "the keeper is started (the documented recovery: «Перезапустить сервис» route-init on the panel)" \
    start_keeper
step "the pair settles again (devbox healthy, keeper ok, profiles in their states)" settle_pair
step_matching "the keeper's journal names the return (enabled again in the current namespace)" 'route-init: enabled' nlogs route-init 300
