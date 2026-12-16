#!/bin/bash
# S-M20-C7 — The exact scenario of the attempt limit (RB-A2-01, B-A2-09):
# mode reject — three connects in a row (at least 5 s apart), each ends fast
# in NOT_READY (driver-exited); the fourth within 60 s gets 429 rate-limited
# → the client says ERROR rate-limited with retry_after > 0.
# Amendment A-7 (5) to D-004; 61-control-plane.md §2.1, §4;
# 65-tests-and-stand-a2.md §1 (S-M20-C7). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

cleanup() { dummy_ctl vpn-corp2 mode accept >/dev/null 2>&1; true; }
connect_to() { otp_connect corp2 ${2:-120} "${3-$STAND_OTP_CODE}" 0 >"$1" 2>&1 || true; tail -n 1 "$1"; }

scenario_begin S-M20-C7 \
    "the attempt limit: three refused codes in a row are three attempts; the fourth within 60 s is 429 rate-limited and the client says ERROR rate-limited with retry_after" \
    "Amendment A-7 (5) to D-004; 61-control-plane.md sections 2.1 and 4; 65-tests-and-stand-a2.md section 1 (S-M20-C7)"
E=$STAND_EVIDENCE/$SCEN_NAME

precondition "the OTP profile awaits a code with an empty window (the sidecar restarted: the counters are memory)" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
step_waits "the sidecar is back in awaiting-otp" 120 5 bash -c 'nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\""'
step "mode reject set" dummy_ctl vpn-corp2 mode reject

step "attempt 1: NOT_READY driver-exited" bash -c 'connect_to "$1"; verdict_in "$1" NOT_READY driver-exited' _ "$E/attempt1.txt"
sleep 6
step "attempt 2 (>= 5 s later): NOT_READY driver-exited" bash -c 'connect_to "$1"; verdict_in "$1" NOT_READY driver-exited' _ "$E/attempt2.txt"
sleep 6
step "attempt 3 (>= 5 s later): NOT_READY driver-exited" bash -c 'connect_to "$1"; verdict_in "$1" NOT_READY driver-exited' _ "$E/attempt3.txt"
step "the limiter counted three accepted attempts in the window" bash -c '[ "$(nexec vpn-corp2 cat /run/g9s-vpn/state.json | j "d[\"attempts\"][\"used\"]")" = 3 ] && echo "attempts.used: 3"'
step "attempt 4 within 60 s: ERROR rate-limited" bash -c 'connect_to "$1"; verdict_in "$1" ERROR rate-limited' _ "$E/attempt4.txt"
step_matching "the hint names a positive retry_after" 'retry after [1-9][0-9]* s' cat "$E/attempt4.txt"
step_fails_matching "a direct POST is refused by the supervisor's code: 429 rate-limited" '^429$' \
    ctl_post /profiles/corp2/connect "{\"code\": \"$STAND_OTP_CODE\"}"
step "still three attempts: the refused fourth started nothing" bash -c '[ "$(nexec vpn-corp2 cat /run/g9s-vpn/state.json | j "d[\"attempts\"][\"used\"]")" = 3 ] && echo "attempts.used: 3"'
step_waits "the window passed (about 60 s after the first attempt): a code is admitted again" 120 10 \
    bash -c 'dummy_ctl vpn-corp2 mode accept >/dev/null; connect_to "$1" 200 >/dev/null; verdict_in "$1" CONNECTED' _ "$E/attempt5.txt"
