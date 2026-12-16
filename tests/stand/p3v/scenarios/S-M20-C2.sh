#!/bin/bash
# S-M20-C2 — The verdicts of the client, seven explicit steps (RB-A2-03):
# (1) an empty input: NOT_READY otp-required, no attempt; (2) mode reject:
# NOT_READY driver-exited; (3) mode accept: CONNECTED; (4) the client is
# closed after its code (mode stall): the attempt goes on in the supervisor,
# a second client follows it without a second code (409 attempt-in-progress
# observed by a direct POST), CONNECTED; (5) in state up: CONNECTED without
# a question; (6) `expire 30`: the driver leaves, awaiting-otp driver-exited,
# an empty input is NOT_READY, a new code CONNECTED; (7) `stop`: NOT_READY
# (awaits), `connect`: CONNECTED.
# Amendment A-7 (1) (4) to D-004; RB-A2-01, RB-A2-03; 61-control-plane.md
# §2.3, §4; 65-tests-and-stand-a2.md §1 (S-M20-C2). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

used() { nexec vpn-corp2 cat /run/g9s-vpn/state.json | j 'd["attempts"]["used"]'; }
connect_to() {   # connect_to <file> [window] [code] [close-after-code]: the terminal of `g9s-vpn connect corp2` kept in <file>
    otp_connect corp2 ${2:-200} "${3-$STAND_OTP_CODE}" ${4:-0} >"$1" 2>&1 || true
    cat "$1"
}
cleanup() { dummy_ctl vpn-corp2 mode accept >/dev/null 2>&1; true; }

scenario_begin S-M20-C2 \
    "the seven verdict steps: empty input, reject, accept, a client closed after its code (the attempt goes on, no second code), up without a question, expiry, stop and connect" \
    "Amendment A-7 (1) (4) to D-004; RB-A2-01, RB-A2-03; 61-control-plane.md sections 2.3 and 4; 65-tests-and-stand-a2.md section 1 (S-M20-C2)"

precondition "the OTP sidecar is reset after the preceding scenario" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the stand is up and the OTP profile awaits a code" wait_for 240 5 bash -c '
    nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\"" \
    && nstate router | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
E=$STAND_EVIDENCE/$SCEN_NAME

# (1) an empty input: no attempt
U0=$(used)
step "(1) connect with an empty input: NOT_READY otp-required" bash -c 'connect_to "$1" 60 ""; verdict_in "$1" NOT_READY otp-required' _ "$E/step1-empty.txt"
step "(1) no attempt was counted" bash -c '[ "$(used)" = "$1" ] && echo "attempts.used unchanged: $1"' _ "$U0"

# (2) mode reject: the code is refused, the driver leaves
step "(2) mode reject set" dummy_ctl vpn-corp2 mode reject
step "(2) connect: NOT_READY driver-exited" bash -c 'connect_to "$1" 120; verdict_in "$1" NOT_READY driver-exited' _ "$E/step2-reject.txt"
step "(2) the profile is back in awaiting-otp with reason driver-exited" bash -c 'nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"reason\": \"driver-exited\""'

# (3) mode accept: CONNECTED
step "(3) mode accept set" dummy_ctl vpn-corp2 mode accept
sleep 6
step "(3) connect: CONNECTED" bash -c 'connect_to "$1" 200; verdict_in "$1" CONNECTED' _ "$E/step3-accept.txt"
step "(3) the profile is up" bash -c 'nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\""'

# (4) a client closed after its code (mode stall): the attempt goes on; a second client follows it, no second code
# `g9s-vpn stop` answers NOT_READY awaiting-otp with exit 2: that is the outcome of a stop (step 7 below).
step "(4) mode stall set; the profile stopped and awaiting" bash -c 'dummy_ctl vpn-corp2 mode stall && dev_run "g9s-vpn stop corp2; test \$? -eq 2" && sleep 3'
U4=$(used)
step "(4) terminal 1: the code is typed and the terminal closes 3 s later (the attempt stays in the supervisor)" \
    bash -c 'otp_connect corp2 100 "$STAND_OTP_CODE" 3 >"$1" 2>&1; rc=$?; cat "$1"; [ "$rc" = 3 ] && echo "terminal closed (helper rc=3)"' _ "$E/step4-terminal1.txt"
step_matching "(4) the supervisor runs the attempt (connecting, driver running)" '"state": "connecting"' nexec vpn-corp2 cat /run/g9s-vpn/state.json
step_fails_matching "(4) a direct POST connect during the attempt: 409 attempt-in-progress (one attempt only)" \
    'attempt-in-progress' ctl_post /profiles/corp2/connect "{\"code\": \"$STAND_OTP_CODE\"}"
( connect_to "$E/step4-terminal2.txt" 200 "" 0 >/dev/null 2>&1 ) &   # "" — the helper could only type an empty line; the client must not ask at all
sleep 5
step "(4) terminal 2 never asked a second code" bash -c '[ "$(command grep -c "OTP for corp2: " "$1")" = 0 ] && echo "no prompt in terminal 2"' _ "$E/step4-terminal2.txt"
step "(4) the stall is released on the driver's socket: the attempt connects" dummy_ctl vpn-corp2 connect
wait
step "(4) terminal 2: CONNECTED by following the attempt" bash -c 'verdict_in "$1" CONNECTED && tail -n 1 "$1"' _ "$E/step4-terminal2.txt"
step "(4) exactly one attempt was counted for the two terminals" bash -c '[ "$(used)" = "$(( $1 + 1 ))" ] && echo "attempts.used: $1 -> $(used)"' _ "$U4"

# (5) in state up: CONNECTED without a question
step "(5) connect while up: CONNECTED without a question" bash -c 'connect_to "$1" 60; verdict_in "$1" CONNECTED && [ "$(command grep -c "OTP for corp2: " "$1")" = 0 ] && echo "no prompt"' _ "$E/step5-up.txt"

# (6) expiry: `expire 30` → the driver leaves after 30 s. The limiter admits 3 attempts per 60 s: the window is
# let to pass. The profile is stopped first (a connect while up starts nothing new) and the mode file is one
# document rewritten key by key: `stall` from (4) is still there and is read whenever a driver starts — both
# found on the stand (2026-12-16): the "expiring" session was the old one, and the connect of (7) stalled.
sleep 61
step "(6) the profile stopped for the session that expires (NOT_READY awaiting-otp, exit 2)" \
    bash -c 'out=$(dev_run "g9s-vpn stop corp2; echo rc=\$?" | tr -d "\r"); printf "%s\n" "$out" | command grep -q "^NOT_READY awaiting-otp"'
step "(6) mode accept for the session that expires" dummy_ctl vpn-corp2 mode accept
step "(6) g9s-dummy-ctl expire 30" dummy_ctl vpn-corp2 expire 30
sleep 6
step "(6) a new connect starts a session that expires: CONNECTED" bash -c 'connect_to "$1" 200; verdict_in "$1" CONNECTED' _ "$E/step6-connect.txt"
step_waits "(6) about 30 s later the driver has left: awaiting-otp, reason driver-exited" 90 5 \
    bash -c 'nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"reason\": \"driver-exited\".*\"state\": \"awaiting-otp\""'
step "(6) an empty input now: NOT_READY" bash -c 'connect_to "$1" 60 ""; verdict_in "$1" NOT_READY' _ "$E/step6-empty.txt"
step "(6) a new code: CONNECTED" bash -c 'connect_to "$1" 200; verdict_in "$1" CONNECTED' _ "$E/step6-newcode.txt"

# (7) stop: NOT_READY (awaits); connect: CONNECTED — a session without expiry
step "(7) the session of (7) does not expire (expire 0)" dummy_ctl vpn-corp2 expire 0
step "(7) stop: NOT_READY awaiting-otp (exit 2)" bash -c 'out=$(dev_run "g9s-vpn stop corp2; echo rc=\$?" | tr -d "\r"); echo "$out"; printf "%s\n" "$out" | command grep -q "^NOT_READY awaiting-otp" && printf "%s\n" "$out" | command grep -q "^rc=2"'
step "(7) connect: CONNECTED" bash -c 'connect_to "$1" 200; verdict_in "$1" CONNECTED' _ "$E/step7-connect.txt"
step_matching "(7) the dummy mode is back to accept (cleanup)" '^OK mode accept$' dummy_ctl vpn-corp2 mode accept
