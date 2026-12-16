#!/bin/bash
# S-M15-B1 — The real triple after a restart of the container daemon: the
# keeper waits for the router, devbox is NOT restarted before sshd answers
# (zero restarts), the pair recovers without any host tool; the OTP profile
# waits with no attempt. In the panel delivery the project row shows the
# degradation, then "applied + degraded by the code"; after the code —
# converged. The daemon restart needs the operator's sanction:
# STAND_ALLOW_DAEMON_RESTART=yes in env.stand.
# Amendment A-5 (5) to D-004; design/62-route-init-keeper.md §8;
# 65-tests-and-stand-a2.md §1 (S-M15-B1). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

cleanup() { [ "$STAND_DELIVERY" = panel ] && panel_fini; return 0; }

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M15-B1 \
    "after a restart of the container daemon the keeper waits for the router, devbox is not restarted before sshd, the pair recovers by itself; the OTP profile waits with no attempt" \
    "Amendment A-5 (5) to D-004; 62-route-init-keeper.md section 8; 65-tests-and-stand-a2.md section 1 (S-M15-B1)"

precondition "the stand is up (keeper ok, corp1 up, corp2 awaiting the code, router healthy)" bash -c '
    nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
    && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\"" \
    && nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\"" \
    && nstate router | command grep -q "^running healthy"'
precondition "systemd is the service manager of the node (the daemon restart goes through systemctl)" node 'command -v systemctl >/dev/null && systemctl is-active docker >/dev/null && echo systemd-ok'
precondition "the operator's sanction for the daemon restart (STAND_ALLOW_DAEMON_RESTART=yes)" bash -c '[ "$1" = yes ]' _ "${STAND_ALLOW_DAEMON_RESTART:-}"

# 1. the snapshot before
DEVBOX_BEFORE=$(ninspect devbox '{{.RestartCount}}')
RI_BEFORE=$(ninspect route-init '{{.Id}} {{.RestartCount}}')
evidence before.txt node 'svcs; echo "devbox RestartCount $($D inspect -f "{{.RestartCount}}" "$(cid devbox)")"; echo "route-init $($D inspect -f "{{.Id}} {{.RestartCount}}" "$(cid route-init)")"'

# 2. the daemon restart (sanctioned), then the time until sshd answers
T0=$(date +%s)
step "systemctl restart docker on the node (sanctioned)" node 'sudo -n systemctl restart docker && echo restarted'
step_waits "devbox is healthy again (sshd answers the health check)" 300 5 bash -c 'nstate devbox | command grep -q "^running healthy"'
T1=$(date +%s)
step_note "time until devbox was healthy after the daemon restart" "$((T1 - T0)) s (wall clock of the scenario, polling every 5 s)"

# 4. zero restarts of devbox; the keeper: same container, ok
step "devbox: RestartCount unchanged (zero restarts before sshd)" \
    bash -c '[ "$(ninspect devbox "{{.RestartCount}}")" = "$1" ] && echo "RestartCount devbox: $1"' _ "$DEVBOX_BEFORE"
step_waits "the keeper is healthy and ok in the current namespace" 240 5 \
    bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
step "the keeper is the same container (its id is unchanged)" bash -c '[ "$(ninspect route-init "{{.Id}}")" = "${1%% *}" ] && echo "route-init id unchanged"' _ "$RI_BEFORE"
step_matching "keeper journal: it waited for the router and enabled again (no FATAL)" 'route-init: (waiting for the router|enabled)' nlogs route-init 300
step_not_matching "keeper journal: no FATAL line" 'route-init: FATAL' nlogs route-init 300
# C1: the OTP profile waits with no attempt
step_matching "the OTP profile waits for the command (awaiting-otp, no attempt, no driver)" \
    '"state": "awaiting-otp".*"used": 0|"used": 0.*"state": "awaiting-otp"' nexec vpn-corp2 cat /run/g9s-vpn/state.json
step "the OTP sidecar driver is not running after the daemon restart" \
    bash -c '[ "$(nexec vpn-corp2 cat /run/g9s-vpn/state.json | j "d[\"driver\"][\"running\"]")" = false ] && echo "driver.running: false"'
evidence after.txt node 'svcs; echo "devbox RestartCount $($D inspect -f "{{.RestartCount}}" "$(cid devbox)")"; echo "route-init $($D inspect -f "{{.Id}} {{.RestartCount}}" "$(cid route-init)")"'

# 5. the row of the Path A stand: degradation, then "applied + degraded by the code"; after the code — converged
if [ "$STAND_DELIVERY" = panel ]; then
    evidence row-after-daemon-restart.txt row
    step "row: applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
    step "g9s-vpn connect corp2 from the real SSH terminal: CONNECTED" \
        bash -c 'otp_connect corp2 200 >"$1"; cat "$1"; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
    step "row: converged after the code" wait_converged 240
else
    step_not_proven "the project row of the Path A stand (degraded, then applied + degraded, then converged)" \
        "needs the panel delivery: run S-M15-B1 with STAND_DELIVERY=panel (the same daemon restart, sanctioned)"
fi
