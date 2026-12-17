#!/bin/bash
# S-M15-B7 — The state records of the keeper removed under a running keeper
# (a hand with host access instead of the runbook's order: the base template
# first, then the records). The keeper refuses by name — `original-lost` —
# and nothing is recorded and nothing of the namespace is touched: the SSH
# return table, the default, rule 100 and table 5348 stay as they were, and
# the terminal of the operator to devbox stays open.
# The way back is the paired one: the owner and the keeper recreated together
# (the panel's «Пересоздать», the paired recreate of the compose project) —
# a new namespace, the keeper records the real original default on its first
# start, the barrier passes on the first start of the new owner. In the panel
# delivery the row after the recovery is recorded, and «Развернуть» is pressed
# only if the row did not come back by itself.
# A plain restart of the owner alone is not relied on (measured on the
# sandbox, 2026-12-17, four runs): the keeper is restarted by its policy
# every second or two, and an attempt that falls on the moment the owner is
# down fails at the engine ("cannot join network namespace of a non running
# container"), after which the engine restarts the keeper no more and the
# owner dies at its barrier every 180 s — it returned the pair in three runs
# out of four.
# Found on the stand (2026-12-17): before the fix the keeper took the routed
# default for the original one, rebuilt the SSH return table for the transit
# device (the terminal was closed while devbox kept running) and refused
# `transit-unreachable` on every start.
# D-004 (в), (к); runbook p3v-vpn.md (the codes of route-init);
# 65-tests-and-stand-a2.md §1 (S-M15-B7). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

cleanup() {
    # A failed or unproven run may leave the keeper in its refusal loop (or dead at the engine): the pair
    # is returned the way the scenario returns it — the owner and the keeper recreated together.
    if [ "$SCEN_FAILED" -gt 0 ] || [ "$SCEN_NOTPROVEN" -gt 0 ]; then
        if [ "$STAND_DELIVERY" = panel ]; then
            ( panel_call 200 recreate >/dev/null 2>&1 ) || true
        else
            compose up -d --force-recreate devbox route-init >/dev/null 2>&1 || true
        fi
    fi
    [ "$STAND_DELIVERY" = panel ] && panel_fini
    return 0
}

snapshot() {   # the SSH return path and the routing of the owner's namespace, read by the host through nsenter
    node 'p=$($D inspect -f "{{.State.Pid}}" "$(cid devbox)"); [ "$p" -gt 0 ] || exit 1
          sudo -n nsenter -t "$p" -n sh -c "nft list table inet g9s_ssh_return; ip -4 route show default; ip rule show | command grep \"^100:\"; ip route show table 5348"'
}
records() {   # the names of the files in the state directory of the keeper (root only on the node)
    node 'sudo -n ls -A "$HP/services/vpn/route-init" 2>/dev/null | sort | tr "\n" " "; echo'
}
digest() { shasum -a 256 | cut -d' ' -f1; }
# The keeper's journal is read since the injection, never as a tail: the container is the same between two runs
# and its log carries the refusals of the previous run — a wait over the tail was satisfied at once by them
# (the sandbox, 2026-12-17: the journal window of the run was still empty).
keeper_since() {   # keeper_since: the journal of the keeper since the injection (the clock of the node)
    node "\$D logs -t --since $T0U \$(cid route-init) 2>&1 </dev/null"
}

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M15-B7 \
    "the state records removed under a running keeper are a named refusal (original-lost) that records nothing and touches nothing: the SSH return path stays and the terminal of the operator stays open; the paired recreate of the owner and the keeper returns the pair" \
    "D-004 items (v) and (k); runbook p3v-vpn.md (the codes of route-init); 65-tests-and-stand-a2.md section 1 (S-M15-B7)"

precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the stand is up (keeper ok, corp1 up, corp2 awaiting the code, router healthy)" bash -c '
    nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
    && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\"" \
    && nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\"" \
    && nstate router | command grep -q "^running healthy"'
precondition "the node has nft (the table is read by the host through nsenter)" node 'command -v nft >/dev/null && echo nft-present'

evidence before.txt snapshot
BEFORE=$(snapshot | digest)
RECORDS_BEFORE=$(records)
T0U=$(node 'date -u +%Y-%m-%dT%H:%M:%SZ' | tail -n 1)

# 1. the records vanish under the running keeper: a named refusal that touches nothing
step "both state records are removed under the running keeper (failure injection: a hand with host access)" \
    node 'sudo -n rm -f "$HP/services/vpn/route-init/readiness.json" "$HP/services/vpn/route-init/original-default.json" && echo removed'
step_waits "the keeper refuses by name at its next readback (FATAL original-lost; the readback comes within 30 s)" 120 5 \
    bash -c 'keeper_since | command grep -q "route-init: FATAL: original-lost: no original-default record"'
evidence keeper-journal.txt keeper_since
evidence after.txt snapshot
step "nothing of the namespace was touched: the SSH return table, the default, rule 100 and table 5348 are as before" \
    bash -c '[ "$(snapshot | digest)" = "$1" ] && echo "the namespace is as before it"' _ "$BEFORE"
step "no record was written (the directory is empty: the routed default was not taken for the original one)" \
    bash -c '[ -z "$(records)" ] && echo "no records"' _
step_waits "the refusal repeats on every start of the keeper (the restart loop is named)" 120 10 \
    bash -c '[ "$(keeper_since | command grep -c "route-init: FATAL: original-lost: ")" -ge 2 ] && echo "the refusal repeats"'
# The journal carries the timestamps of the engine before every line: the lines are counted, not anchored.
step "every refusal in the journal of the keeper since the injection is the named one, nothing else" \
    bash -c 'f=$(command grep -c "route-init: FATAL" "$1"); n=$(command grep -c "route-init: FATAL: original-lost: " "$1")
              [ "$f" -ge 1 ] && [ "$f" = "$n" ] && echo "$n refusal(s) since the injection, all original-lost"' \
    _ "$STAND_EVIDENCE/$SCEN_NAME/keeper-journal.txt"
step "SSH to devbox still works — the terminal of the operator is not affected" dev_run 'echo ssh-ok'
[ "$STAND_DELIVERY" = panel ] && evidence row-refusal.txt row

# 2. The way back: the owner and the keeper recreated together — a new namespace, the keeper records the
# real original default on its first start, the barrier passes on the first start of the owner. A plain
# restart of the owner alone is not relied on (the header of the scenario; the evidence of the session).
if [ "$STAND_DELIVERY" = panel ]; then
    step "«Пересоздать» (200 or 202): the owner and the keeper are recreated together" panel_call "200 202" recreate
else
    step "the paired recreate of the owner and the keeper (the compose project)" compose up -d --force-recreate devbox route-init
fi
step_waits "devbox is healthy again (the barrier passed on the first start of the new container)" 300 5 \
    bash -c 'nstate devbox | command grep -q "^running healthy"'
evidence devbox-journal.txt node "\$D logs -t \$(cid devbox) 2>&1 </dev/null"   # the whole journal of the new container
step "one start of sshd in the new container, the barrier passed on it, no refusal" \
    bash -c 'j=$(command grep -c "devbox-entrypoint: starting sshd" "$1"); p=$(command grep -c "route barrier: passed" "$1")
              bad=$(command grep -cE "route barrier: (timed out|route-init failed)|devbox-entrypoint: FATAL" "$1")
              [ "$j" = 1 ] && [ "$p" = 1 ] && [ "$bad" = 0 ] && echo "sshd started once; the barrier passed once"' \
    _ "$STAND_EVIDENCE/$SCEN_NAME/devbox-journal.txt"
step_waits "the keeper is healthy and ok in the new namespace" 240 5 \
    bash -c 'nstate route-init | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'
step_matching "the records are written anew for the new namespace (the real original default; readiness enabled)" \
    '"state": "enabled"' node 'sudo -n cat "$HP/services/vpn/route-init/readiness.json" </dev/null'
step "the two records are there again" bash -c '[ "$(records)" = "original-default.json readiness.json " ] && echo "both records are back"' _
if [ "$STAND_DELIVERY" = panel ]; then
    evidence row-after-recovery.txt row
    step_note "the row right after «Пересоздать»" "$(row | row_field "r['verdict']['reason'] + ' / ' + r['apply_state']['status'] + (': ' + r['apply_state']['reason'] if r['apply_state'].get('reason') else '')" 2>/dev/null)"
    if wait_applied_degraded 120 vpn-corp2 >/dev/null 2>&1; then
        step_note "the row" "applied and degraded by waiting for the code right after «Пересоздать» — no further action"
    else
        step "row: «Развернуть» after the recovery (201 or 202)" bash -c 'panel_call "201 202" deploy'
    fi
    step "row: applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
fi
