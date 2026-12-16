#!/bin/bash
# S-M15-B3 — The observation window of the panel against the barrier and the
# exit of the keeper: after «Перезапустить сервис» devbox the project row
# shows neither start_watch_failed nor agent_deferred (one fall raised by the
# policy is a success with a warning), then "applied + degraded by the code";
# the duration of the state is measured.
# Amendment A-5 to D-004; design/62-route-init-keeper.md §8; facts P-5, P-7;
# 65-tests-and-stand-a2.md §1 (S-M15-B3). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M15-B3 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() { panel_fini; }

watch_row() {   # watch_row <seconds> <file> <expected restart count>: row changes go to <file>.rows, the summary to stdout
    local deadline=$((SECONDS + $1)) file=$2 expected_rc=$3 rows=$2.rows
    local last="" cur t0=$SECONDS failures=0 reached=no current_rc
    : >"$rows"
    while :; do
        cur=$(row) || cur='<no row>'
        if [ "$cur" != "$last" ]; then
            echo "t+$((SECONDS - t0))s $cur" >>"$rows"; last=$cur
            case $cur in *start_watch_failed*|*agent_deferred*) failures=$((failures + 1));; esac
        fi
        # Who restarts the keeper (its policy or the panel's tool) is not the row's business (the stand,
        # 2026-12-16: after the button the keeper returned with its RestartCount unchanged); the return
        # is asserted by the steps after the watch.
        if printf '%s' "$cur" | row_field "r['verdict']['sync'] == 'in-sync' and r['apply_state']['status'] == 'applied' and $ROW_SETTLED and $ROW_BAD == ['vpn-corp2']" | command grep -qx true; then
            reached=yes; break
        fi
        [ "$SECONDS" -ge "$deadline" ] && break
        sleep 2
    done
    echo "t+$((SECONDS - t0))s reached=$reached failures=$failures"
}

panel_init
scenario_begin S-M15-B3 \
    "after «Перезапустить сервис» devbox the project row shows no start_watch_failed / agent_deferred while the keeper exits and returns (one fall raised by the policy is a success), then applied + degraded by the code" \
    "Amendment A-5 to D-004; 62-route-init-keeper.md section 8; 65-tests-and-stand-a2.md section 1 (S-M15-B3)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the pair is up and the row applied + degraded by the code" wait_applied_degraded 300 vpn-corp2
precondition "the keeper is ok" bash -c 'nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'

RI_RC=$(ninspect route-init '{{.RestartCount}}')
T0=$SECONDS
T0U=$(date -u +%Y-%m-%dT%H:%M:%SZ)
step "«Перезапустить сервис» devbox (200; the warnings of the answer are printed)" panel_call 200 restart_service devbox
evidence row-watch.txt watch_row 300 "$STAND_EVIDENCE/$SCEN_NAME/row-watch" "$RI_RC"
step_matching "the row reached in-sync + applied" ' reached=yes ' bash -c 'tail -n 1 "$1"' _ "$STAND_EVIDENCE/$SCEN_NAME/row-watch.txt"
step_matching "the row never showed start_watch_failed or agent_deferred" ' failures=0$' bash -c 'tail -n 1 "$1"' _ "$STAND_EVIDENCE/$SCEN_NAME/row-watch.txt"
step_note "duration of the state" "from the restart to in-sync + applied: $(tail -n 1 "$STAND_EVIDENCE/$SCEN_NAME/row-watch.txt") (t+ of the last line); the sequence of rows is in row-watch.rows"
step "row: applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
step_waits "the keeper is healthy and ok again" 240 5 \
    bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
# Who restarts the keeper is the tool's business (the stand, 2026-12-16: after the panel's button the keeper is
# ok in the current namespace with its RestartCount unchanged — the panel's tools restart it themselves; when the
# policy does it, the journal names the orphaning): the fact asserted is the return.
step "the keeper was started after the button and returned (the fall is named when the policy did it)" \
    bash -c 's=$(ninspect route-init "{{.State.StartedAt}}" | cut -c1-19); [ "$s" \> "$1" ] && echo "keeper started ${s}Z (the button: $1); RestartCount $2 -> $(ninspect route-init "{{.RestartCount}}"); $(nlogs route-init 300 | command grep -c "route-init: orphaned") orphaning line(s) in the journal"' \
    _ "$T0U" "$RI_RC"
