#!/bin/bash
# S-M20-C3 — The one-time code after a successful connect is in no argv,
# environment or file of the processes of the three containers (devbox,
# router, sidecar) and in none of their journals (the scan runs from the
# host shell of the node, independently of the components); the three
# verdicts carry no OTP_IN_LOGS. Positive control of sensitivity (RB-A2-01):
# dummy mode `echo` — the driver prints the code — must give OTP_IN_LOGS
# (the controls of the router and the client are static, in modules b and g).
# Amendment A-7 (4) (8) to D-004; RB-A2-01; 61-control-plane.md §6;
# 65-tests-and-stand-a2.md §1 (S-M20-C3). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

cleanup() { dummy_ctl vpn-corp2 mode accept >/dev/null 2>&1; true; }
sidecar_flag() { nexec vpn-corp2 cat /run/g9s-vpn/state.json | j 'd["otp_in_logs"]'; }
router_flag() { ctl_get /profiles/corp2 | j 'd["otp_in_logs"]'; }

scenario_begin S-M20-C3 \
    "after a successful connect the code is in no argv, environment, file or journal of the three containers and no verdict says OTP_IN_LOGS; the dummy mode echo is the positive control" \
    "Amendment A-7 (4) (8) to D-004; RB-A2-01; 61-control-plane.md section 6; 65-tests-and-stand-a2.md section 1 (S-M20-C3)"

precondition "the OTP sidecar is reset after the preceding scenario" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the stand is up and the OTP profile awaits a code" wait_for 240 5 bash -c '
    nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\"" && nstate router | command grep -q "^running healthy"'
E=$STAND_EVIDENCE/$SCEN_NAME

# the successful connect (mode accept; the stand code is a test value)
step "mode accept; the code entered on the terminal: CONNECTED" bash -c 'dummy_ctl vpn-corp2 mode accept >/dev/null && otp_connect corp2 200 >"$1" 2>&1; cat "$1" | tail -n 3; verdict_in "$1" CONNECTED' _ "$E/otp-connect.txt"
step "verdict 1 (the client): no OTP_IN_LOGS" bash -c '! command grep -q OTP_IN_LOGS "$1" && echo "client output without OTP_IN_LOGS"' _ "$E/otp-connect.txt"
step "verdict 2 (the sidecar): otp_in_logs false" bash -c '[ "$(sidecar_flag)" = false ] && echo "sidecar otp_in_logs: false"'
step "verdict 3 (the router): otp_in_logs false" bash -c '[ "$(router_flag)" = false ] && echo "router otp_in_logs: false"'

# 1. argv and environment of every process of the three containers
step_matching "devbox: no process holds the code in cmdline or environ" '^proc-hits=0 $' scan_proc devbox "$STAND_OTP_CODE"
step_matching "router: no process holds the code in cmdline or environ" '^proc-hits=0 $' scan_proc router "$STAND_OTP_CODE"
step_matching "sidecar vpn-corp2: no process holds the code in cmdline or environ" '^proc-hits=0 $' scan_proc vpn-corp2 "$STAND_OTP_CODE"
# 2. files of the containers (tmpfs, /etc, /run)
step_matching "devbox: no text file under etc, run, var, tmp holds the code as a token" '^text-hits=0 ' scan_files devbox "$STAND_OTP_CODE"
step_matching "router: no text file under etc, run, var, tmp holds the code as a token" '^text-hits=0 ' scan_files router "$STAND_OTP_CODE"
step_matching "sidecar vpn-corp2: no text file under etc, run, var, tmp holds the code as a token" '^text-hits=0 ' scan_files vpn-corp2 "$STAND_OTP_CODE"
# 3. the journals of the three containers, scanned from the host shell
step_matching "devbox journal: no line holds the code" '^log-hits=0$' scan_logs devbox "$STAND_OTP_CODE"
step_matching "router journal: no line holds the code" '^log-hits=0$' scan_logs router "$STAND_OTP_CODE"
step_matching "sidecar journal (supervisor and driver output): no line holds the code" '^log-hits=0$' scan_logs vpn-corp2 "$STAND_OTP_CODE"
step_matching "the sidecar's own `logs` endpoint (redacted ring buffer) holds no code" '^log-hits=0$' \
    bash -c 'ctl_get "/profiles/corp2/logs?lines=500" | command grep -c -F -e "$1" | sed "s/^/log-hits=/" || true' _ "$STAND_OTP_CODE"

# the positive control of sensitivity: the driver prints the code (mode echo)
step "positive control: mode echo set; the profile stopped and awaiting" bash -c 'dummy_ctl vpn-corp2 mode echo >/dev/null && dev_run "g9s-vpn stop corp2" >/dev/null 2>&1; sleep 3; echo ready'
sleep 61   # the limiter: 3 attempts per 60 s — the control is a new accepted attempt
step "positive control: connect in mode echo — the verdict is OTP_IN_LOGS (the incident overrides CONNECTED)" \
    bash -c 'otp_connect corp2 200 >"$1" 2>&1; cat "$1" | tail -n 3; verdict_in "$1" OTP_IN_LOGS' _ "$E/otp-connect-echo.txt"
step_matching "positive control: the sidecar raised its flag" '^true$' sidecar_flag
step_matching "positive control: the router's aggregate carries the incident" '^true$' router_flag
evidence sidecar-journal-echo.txt nlogs vpn-corp2 300
step_note "what the control proves" "the scanner of the sidecar detects the code when a driver really prints it; the line in the journal is the marker [redacted: one-time code detected in the output] (see sidecar-journal-echo.txt)"
step "mode accept again; stopped; a fresh code connects and the flag is gone (it lives until the next attempt)" \
    bash -c 'dummy_ctl vpn-corp2 mode accept >/dev/null && dev_run "g9s-vpn stop corp2" >/dev/null 2>&1; sleep 6; otp_connect corp2 200 >"$1" 2>&1; cat "$1" | tail -n 2; verdict_in "$1" CONNECTED && [ "$(sidecar_flag)" = false ] && echo "sidecar otp_in_logs: false again"' _ "$E/otp-connect-after.txt"
