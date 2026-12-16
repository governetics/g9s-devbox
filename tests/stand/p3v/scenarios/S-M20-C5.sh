#!/bin/bash
# S-M20-C5 — The exact scenario of the timeout after the command (RB-A2-01):
# mode stall → the connect is accepted (202) → at connect_timeout the driver
# is stopped and the supervisor EXITS (last-exit.json: connect-timeout), the
# container is restarted by the policy (the profile is unreachable to the
# router meanwhile) → awaiting-otp with reason connect-timeout → the client
# says NOT_READY (not NOT_RUNNING): the transient unreachability is not
# terminal.
# Amendment A-6 (7), A-7 (5) to D-004; RB-A2-01; 61-control-plane.md §2.3;
# 65-tests-and-stand-a2.md §1 (S-M20-C5). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

cleanup() { dummy_ctl vpn-corp2 mode accept >/dev/null 2>&1; true; }
reason() { ctl_get /profiles/corp2 | j 'd["reason"]'; }
state() { ctl_get /profiles/corp2 | j 'd["state"]'; }

scenario_begin S-M20-C5 \
    "the timeout after the command: stall, connect-timeout, the supervisor exits and the policy restarts it, awaiting-otp with the reason kept, the client says NOT_READY connect-timeout — not NOT_RUNNING" \
    "Amendment A-6 (7), A-7 (5) to D-004; RB-A2-01; 61-control-plane.md section 2.3; 65-tests-and-stand-a2.md section 1 (S-M20-C5)"

precondition "the OTP profile awaits a code (stopped, reason cleared by a restart of the sidecar)" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
step_waits "the sidecar is back in awaiting-otp" 120 5 bash -c '[ "$(state)" = awaiting-otp ]'
RC0=$(ninspect vpn-corp2 '{{.RestartCount}}')
E=$STAND_EVIDENCE/$SCEN_NAME

step "mode stall set (the driver reads the code and connects nothing)" dummy_ctl vpn-corp2 mode stall
step "connect on the terminal: the command was accepted, the window ended, the verdict is NOT_READY connect-timeout" \
    bash -c 'otp_connect corp2 200 >"$1" 2>&1; cat "$1" | tail -n 3; verdict_in "$1" NOT_READY connect-timeout' _ "$E/otp-connect-stall.txt"
step_not_matching "the verdict is not NOT_RUNNING (the transient unreachability was not terminal)" 'NOT_RUNNING' cat "$E/otp-connect-stall.txt"
step "the supervisor exited at connect_timeout and the policy restarted the container (RestartCount grew)" \
    bash -c 'r1=$(ninspect vpn-corp2 "{{.RestartCount}}"); echo "RestartCount: $1 -> $r1"; [ "$r1" -gt "$1" ]' _ "$RC0"
step_matching "the journal of the previous run names the connect timeout (the line survives in the container journal)" \
    'connect-timeout|connect timeout|timed out' nlogs vpn-corp2 400
step "after the restart: awaiting-otp with reason connect-timeout (read back from last-exit.json)" \
    bash -c '[ "$(state)" = awaiting-otp ] && [ "$(reason)" = connect-timeout ] && echo "state awaiting-otp, reason connect-timeout"'
step "the reason file was consumed at init (deleted after the read)" bash -c '! nexec vpn-corp2 test -e /var/lib/g9s-vpn/last-exit.json 2>/dev/null && echo "last-exit.json absent after init"'
evidence sidecar-journal.txt nlogs vpn-corp2 400
step "the next connect with a code works again (mode accept): CONNECTED" \
    bash -c 'dummy_ctl vpn-corp2 mode accept >/dev/null && sleep 6 && otp_connect corp2 200 >"$1" 2>&1; cat "$1" | tail -n 2; verdict_in "$1" CONNECTED' _ "$E/otp-connect-after.txt"
