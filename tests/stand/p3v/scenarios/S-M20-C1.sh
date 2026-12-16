#!/bin/bash
# S-M20-C1 — The OTP profile after the start of its container and after an
# imitated reboot (a restart of the container daemon, sanctioned) never
# contacts the server: no driver is started, no attempt is counted; the wait
# is visible on the project row (degraded / container_unhealthy naming the
# OTP sidecar) until the code is entered, then converged.
# Amendment A-7 (3) to D-004; design/61-control-plane.md §4;
# 65-tests-and-stand-a2.md §1 (S-M20-C1). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

cleanup() { [ "$STAND_DELIVERY" = panel ] && panel_fini; return 0; }

waits_without_attempt() {   # waits_without_attempt: no driver was ever started, no attempt counted, state awaiting-otp
    local state
    nlogs vpn-corp2 2000 | command grep -q 'driver started' && return 1
    state=$(nexec vpn-corp2 cat /run/g9s-vpn/state.json) || return 1
    [ "$(printf '%s' "$state" | j 'd["attempts"]["used"]')" = 0 ] \
        && [ "$(printf '%s' "$state" | j 'd["driver"]["running"]')" = false ] \
        && [ "$(printf '%s' "$state" | j 'd["state"]')" = awaiting-otp ]
}

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M20-C1 \
    "the OTP profile waits after the start and after an imitated reboot: no driver, no attempt; the wait is on the project row until the code, then converged" \
    "Amendment A-7 (3) to D-004; 61-control-plane.md section 4; 65-tests-and-stand-a2.md section 1 (S-M20-C1)"

precondition "the OTP sidecar is up and waits (a fresh start of the scenario: the sidecar is restarted so its journal starts here)" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
step_waits "after the start: awaiting-otp, no driver started, attempts.used == 0" 120 5 waits_without_attempt
evidence sidecar-journal-after-start.txt nlogs vpn-corp2 2000

if [ "${STAND_ALLOW_DAEMON_RESTART:-}" = yes ]; then
    step "the imitated reboot: systemctl restart docker on the node (sanctioned)" node 'sudo -n systemctl restart docker && echo restarted'
    step_waits "the stand is back (keeper ok, router healthy)" 300 5 bash -c '
        nstate router | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
    step_waits "after the imitated reboot: awaiting-otp, no driver started since, attempts.used == 0" 180 5 waits_without_attempt
    evidence sidecar-journal-after-reboot.txt nlogs vpn-corp2 2000
else
    step_not_proven "the OTP profile after an imitated reboot (restart of the container daemon)" \
        "needs the operator's sanction: STAND_ALLOW_DAEMON_RESTART=yes in env.stand (the daemon restart of the node)"
fi

if [ "$STAND_DELIVERY" = panel ]; then
    step "row: degraded / container_unhealthy before the code" wait_applied_degraded 300 vpn-corp2
    step_matching "row: the OTP sidecar is the one named unhealthy" '^vpn-corp2:' row_unhealthy
    step "g9s-vpn connect corp2 from the real SSH terminal: CONNECTED" \
        bash -c 'otp_connect corp2 200 >"$1"; cat "$1"; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
    step "row: converged after the code" wait_converged 240
    evidence row-after-code.txt row
else
    step "the code entered on the terminal of the stand: CONNECTED" \
        bash -c 'otp_connect corp2 200 >"$1"; cat "$1"; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
    step_not_proven "the project row before and after the code (degraded, then converged)" \
        "needs the panel delivery: run S-M20-C1 with STAND_DELIVERY=panel"
fi
