#!/bin/bash
# S-M20-C8 — Commands are serialised (RB-A2-06): with a long attempt running
# (mode stall), 1) two parallel connects give ONE attempt (attempts.used +1)
# and the answers 202 + 409 attempt-in-progress (or 503 command-pending);
# 2) a parallel connect + stop give one attempt and the stop lands after it
# in the queue; 3) status queries during the attempt answer at once.
# Amendment A-7 (5) to D-004; RB-A2-06; 61-control-plane.md §2.1;
# 65-tests-and-stand-a2.md §1 (S-M20-C8). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

cleanup() { dummy_ctl vpn-corp2 mode accept >/dev/null 2>&1; true; }
used() { nexec vpn-corp2 cat /run/g9s-vpn/state.json | j 'd["attempts"]["used"]'; }
state() { ctl_get /profiles/corp2 | j 'd["state"]'; }
reason() { ctl_get /profiles/corp2 | j 'd["reason"]'; }
in_background() {   # in_background <file>: a terminal of `g9s-vpn connect corp2` that stays until the attempt ends
    otp_connect corp2 200 "$STAND_OTP_CODE" 0 >"$1" 2>&1 || true
}

scenario_begin S-M20-C8 \
    "commands are serialised: two parallel connects are one attempt (202 + 409), connect + stop is one attempt with the stop queued, status answers during the attempt" \
    "Amendment A-7 (5) to D-004; RB-A2-06; 61-control-plane.md section 2.1; 65-tests-and-stand-a2.md section 1 (S-M20-C8)"
E=$STAND_EVIDENCE/$SCEN_NAME

precondition "the OTP profile awaits a code with an empty window (the sidecar restarted)" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
step_waits "the sidecar is back in awaiting-otp" 120 5 bash -c '[ "$(state)" = awaiting-otp ]'

# 1) two parallel connects: one attempt, 202 + 409
step "mode stall set (the attempt lasts)" dummy_ctl vpn-corp2 mode stall
U1=$(used)
in_background "$E/terminal-1.txt" &  P1=$!
sleep 3
in_background "$E/terminal-2.txt" &  P2=$!
sleep 6
step "during the attempt: exactly one attempt is counted" bash -c '[ "$(used)" = "$(( $1 + 1 ))" ] && echo "attempts.used: $1 -> $(used)"' _ "$U1"
step_matching "during the attempt: the profile is connecting" '^connecting$' state
step_fails_matching "a third command during the attempt (direct POST): 409 attempt-in-progress or 503 command-pending" \
    'attempt-in-progress|command-pending' ctl_post /profiles/corp2/connect "{\"code\": \"$STAND_OTP_CODE\"}"
step "3) status during the attempt answers at once (well under the 5 s of the queue)" \
    bash -c 't0=$(date +%s); ctl_get /status >/dev/null && t1=$(date +%s) && [ $((t1 - t0)) -le 2 ] && echo "status answered in <= $((t1 - t0)) s"'
step "the stall is released: the one attempt connects" dummy_ctl vpn-corp2 connect
wait "$P1" "$P2"
step "terminal 1 followed the attempt: CONNECTED" bash -c 'verdict_in "$1" CONNECTED && echo "terminal 1: $(tail -n 1 "$1")"' _ "$E/terminal-1.txt"
step "terminal 2 followed the same attempt (no second code, no second attempt): CONNECTED" \
    bash -c 'verdict_in "$1" CONNECTED && [ "$(command grep -c "OTP for corp2: " "$1")" = 0 ] && echo "terminal 2: $(tail -n 1 "$1"), no prompt"' \
    _ "$E/terminal-2.txt"
step "still exactly one attempt after the release" bash -c '[ "$(used)" = "$(( $1 + 1 ))" ] && echo "attempts.used: $(used)"' _ "$U1"

# 2) connect + stop in parallel: one attempt, the stop lands after it
sleep 61   # the limiter (3 per 60 s) and the 5 s gap: a clean window for the second part
step "mode stall set; the profile stopped and awaiting" bash -c 'dummy_ctl vpn-corp2 mode stall && dev_run "g9s-vpn stop corp2" >/dev/null 2>&1; sleep 3; echo ready'
U2=$(used)
in_background "$E/terminal-3.txt" &  P3=$!
sleep 3
step "2) stop sent while the attempt runs (the command waits in the queue of the main loop)" \
    bash -c 'out=$(dev_run "g9s-vpn stop corp2; echo rc=\$?" | tr -d "\r"); echo "$out"'
sleep 4
step "2) the stop landed: awaiting-otp with the reason of a stop (one attempt counted)" \
    bash -c '[ "$(used)" = "$(( $1 + 1 ))" ] && [ "$(state)" = awaiting-otp ] && echo "attempts.used: $1 -> $(used); state: $(state); reason: $(reason)"' _ "$U2"
wait "$P3"
step "2) the terminal of the connect reports the outcome of the stopped attempt (NOT_READY)" \
    bash -c 'verdict_in "$1" NOT_READY && echo "terminal 3: $(tail -n 1 "$1")"' _ "$E/terminal-3.txt"
step "mode accept; a fresh code connects" bash -c 'dummy_ctl vpn-corp2 mode accept >/dev/null; sleep 6; otp_connect corp2 200 >"$1" 2>&1; tail -n 1 "$1"; verdict_in "$1" CONNECTED' _ "$E/final-connect.txt"
