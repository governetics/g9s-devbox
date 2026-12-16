#!/bin/bash
# S-M15-B6 — Resources: the keeper under its service limits (0.2 CPU, 64m,
# 32 pids) with a healthcheck every 10 s shows no false `unhealthy` during
# STAND_B6_SECONDS (default 600) of load: canary cycles / tunnel breaks of
# the dummy driver, `status` polls every 2 s (their durations are recorded:
# min / median / max). A false unhealthy would ask for a longer interval —
# by measurement (the manager's decision).
# RB-A2-07 (design/66-review-deltas-a2.md); design/62-route-init-keeper.md
# §6; 65-tests-and-stand-a2.md §1 (S-M15-B6). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

B6_SECONDS=${STAND_B6_SECONDS:-600}
cleanup() { [ "$STAND_DELIVERY" = panel ] && panel_fini; return 0; }

settle_keeper() {   # settle_keeper: keeper healthy and ok, corp1 up
    wait_for 300 5 bash -c '
        nstate route-init | command grep -q "^running healthy" \
        && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
        && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up"'
}

load_loop() {   # load_loop <seconds>: runs ON THE NODE — status polls every 2 s (timed, health sampled), a tunnel break every 30 s
    node ": > /tmp/g9s-b6-durations.txt; : > /tmp/g9s-b6-health.txt; end=\$((\$(date +%s) + $1)); n=0; toggle=0
        while [ \"\$(date +%s)\" -lt \"\$end\" ]; do
            t0=\$(date +%s%N); \$D exec \"\$(cid route-init)\" /usr/local/bin/route-init-entrypoint.sh status >/dev/null 2>&1; t1=\$(date +%s%N)
            echo \$(( (t1 - t0) / 1000000 )) >> /tmp/g9s-b6-durations.txt; n=\$((n + 1))
            \$D inspect -f '{{.State.Health.Status}} {{.State.Health.FailingStreak}}' \"\$(cid route-init)\" >> /tmp/g9s-b6-health.txt
            if [ \$((n % 15)) -eq 0 ]; then
                if [ \$toggle -eq 0 ]; then \$D exec \"\$(cid vpn-corp1)\" g9s-dummy-ctl disconnect >/dev/null 2>&1; toggle=1
                else \$D exec \"\$(cid vpn-corp1)\" g9s-dummy-ctl connect >/dev/null 2>&1; toggle=0; fi
            fi
            sleep 2
        done
        \$D exec \"\$(cid vpn-corp1)\" g9s-dummy-ctl connect >/dev/null 2>&1
        echo \"polls: \$n; health samples: \$(wc -l < /tmp/g9s-b6-health.txt); not healthy: \$(command grep -vc '^healthy 0\$' /tmp/g9s-b6-health.txt)\""
}

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M15-B6 \
    "the keeper with a healthcheck every 10 s under its service limits (0.2 CPU, 64m, 32 pids) shows no false unhealthy under load; the durations of status are recorded" \
    "RB-A2-07 (66-review-deltas-a2.md); 62-route-init-keeper.md section 6; 65-tests-and-stand-a2.md section 1 (S-M15-B6)"

precondition "the keeper is healthy and ok, corp1 is up" settle_keeper
precondition "the keeper runs under the limits of the design (0.2 CPU, 64m, 32 pids) with the healthcheck every 10 s" \
    bash -c '[ "$(ninspect route-init "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}} {{.Config.Healthcheck.Interval}}")" = "200000000 67108864 32 10000000000" ]'
evidence health-log-before.txt ninspect route-init '{{json .State.Health}}'

# 2. the load (on the node: one shell, polls every 2 s with the health sampled each time, a tunnel break every 30 s)
step_matching "load: $B6_SECONDS s of status polls and dummy tunnel breaks — the keeper was healthy in EVERY sample" \
    'not healthy: 0$' load_loop "$B6_SECONDS"
evidence health-samples.txt node 'cat /tmp/g9s-b6-health.txt; rm -f /tmp/g9s-b6-health.txt'
evidence health-log-after.txt ninspect route-init '{{json .State.Health}}'
step_matching "the keeper is healthy now" '^running healthy [0-9]+$' nstate route-init
step "the keeper is ok after the load" bash -c 'nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
step_waits "corp1 is up again (the dummy tunnel reconnected)" 120 3 \
    bash -c 'nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\""'
evidence status-durations.txt node 'cat /tmp/g9s-b6-durations.txt; rm -f /tmp/g9s-b6-durations.txt'
step_matching "durations of status (ms): min / median / max recorded" '^min=.* median=.* max=.* n=[0-9]+$' \
    bash -c 'python3 -c "
import sys
v = sorted(int(x) for x in open(sys.argv[1]).read().split() if x.isdigit())
if not v: raise SystemExit(\"no samples\")
print(\"min=%d median=%d max=%d n=%d\" % (v[0], v[len(v) // 2], v[-1], len(v)))" "$1"' _ "$STAND_EVIDENCE/$SCEN_NAME/status-durations.txt"
step_note "reading of the measurement" "each duration includes docker exec (process start, interpreter, six readback checks); the healthcheck spawns the same command every 10 s — a false unhealthy is the fact that counts, not the duration"
