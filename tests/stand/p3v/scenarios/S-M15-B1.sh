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

# The scenario ends with the code entered and corp2 connected; the next run (and the next scenario) needs the
# OTP profile waiting again — it is returned here, so that a batch does not stop on this precondition.
precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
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

# 2. the daemon restart (sanctioned), then the time until sshd answers. T0U is read on the node: the journals
# below are read "since T0U" by the clock of the node.
T0=$(date +%s)
T0U=$(node 'date -u +%Y-%m-%dT%H:%M:%SZ' | tail -n 1)
step "systemctl restart docker on the node (sanctioned)" node 'sudo -n systemctl restart docker && echo restarted'
step_waits "devbox is healthy again (sshd answers the health check)" 300 5 bash -c 'nstate devbox | command grep -q "^running healthy"'
T1=$(date +%s)
step_note "time until devbox was healthy after the daemon restart" "$((T1 - T0)) s (wall clock of the scenario, polling every 5 s)"

# 4. zero restarts of devbox before sshd; the keeper: same container, ok.
# The restart counter is not the proof: it does not survive a start of the daemon (measured on the sandbox
# node, 2026-12-17: 1 after a fall raised by the policy, 0 after `systemctl restart docker`), so "unchanged"
# compared 0 with 0 and passed always. The journal of devbox since the restart of the daemon is the proof: the
# entrypoint reached "starting sshd" exactly once, and no run refused or timed out before it. The same journal
# window is used for the keeper (its earlier lines are no evidence of what happened after the restart).
nlogs_since() {   # nlogs_since <service>: the journal of the service container since the daemon restart
    node "\$D logs -t --since $T0U \$(cid $1) 2>&1 </dev/null"
}
evidence devbox-journal.txt nlogs_since devbox
evidence keeper-journal.txt nlogs_since route-init
step "devbox: sshd was started once since the restart of the daemon, and no run failed before it (zero restarts before sshd)" \
    bash -c '[ "$(command grep -c "devbox-entrypoint: starting sshd" "$1")" = 1 ] \
        && ! command grep -Eq "devbox-entrypoint: FATAL|route barrier: (timed out|route-init failed)" "$1" \
        && echo "one start of sshd since $2, no refusal"' _ "$STAND_EVIDENCE/$SCEN_NAME/devbox-journal.txt" "$T0U"
step_note "the restart counter of devbox across the daemon restart (a fact, not a proof: the counter starts from 0 with the daemon)" \
    "RestartCount devbox: $DEVBOX_BEFORE -> $(ninspect devbox "{{.RestartCount}}")"
step_waits "the keeper is healthy and ok in the current namespace" 240 5 \
    bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
step "the keeper is the same container (its id is unchanged)" bash -c '[ "$(ninspect route-init "{{.Id}}")" = "${1%% *}" ] && echo "route-init id unchanged"' _ "$RI_BEFORE"
step_matching "keeper journal since the restart: it enabled again" 'route-init: enabled:' cat "$STAND_EVIDENCE/$SCEN_NAME/keeper-journal.txt"
step_note "keeper journal since the restart: waiting for the router" \
    "$(command grep -c "route-init: waiting for the router" "$STAND_EVIDENCE/$SCEN_NAME/keeper-journal.txt") line(s) (none: the router was ready first)"
step_not_matching "keeper journal since the restart: no FATAL line" 'route-init: FATAL' cat "$STAND_EVIDENCE/$SCEN_NAME/keeper-journal.txt"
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
