#!/bin/bash
# S-M14-05 — A failure at every stage of the chain "set -> router -> sidecar
# -> route-init -> readback" is a NAMED refusal, never a DIRECT fallback, and
# the operator returns the previous set (Path A: the previous value of the
# file and the panel's restart; standalone: the file and a restart). Both
# deliveries.
# Amendment A-8 (1) to D-004 (manual rollback); runbook p3v-vpn.md section 7a;
# design/65-tests-and-stand-a2.md §1 (S-M14-05).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] && . ./panel/panel.sh

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/g9s-p3v-05.XXXXXX") || exit 2
BAD=$TMPD/corp2-v025.yaml
MATCHED=10.254.10.80:8080   # a matched endpoint (the canary of corp1: reached through the tunnel)
DIRECT_PORT=22             # the sshd of the node on the router's own default gateway: outside every
                           # profile — DIRECT by the router's MATCH rule; the address is read on the node
BAD_SED='s/- 10\.254\.20\.0\/24/- 10.254.10.0\/24/'   # V025: the route of corp2 overlaps corp1

# The routing of a matched address must stay through the router in every failure (no DIRECT fallback).
route_check() {   # route_check <address> <ERE of the line>
    nexec devbox ip route get "$1" | command grep -Eq -- "$2" && nexec devbox ip route get "$1"
}
via_router() { route_check "${MATCHED%%:*}" "via $VPN_ROUTER_TRANSIT_IP "; }
# The probe is python3, as everywhere else in the stand: the bash of the image is built without the
# /dev/tcp redirections (measured on the stand, 2026-12-16: "No such file or directory" for every target).
# And it asks for an answer, not only for a handshake: the TUN of the router accepts a TCP connection
# before it knows whether the far end exists (measured on the stand, 2026-12-16: a connection to an
# address nobody serves completed its handshake); a dead far end closes without a word.
TCP_PY='import socket, sys
try:
    conn = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
except OSError as exc:
    print("unreachable: %s" % exc)
    raise SystemExit
try:
    conn.settimeout(5)
    conn.sendall(b"\r\n")
    data = conn.recv(256)
    print("reachable" if data else "unreachable: closed without an answer")
except OSError as exc:
    print("unreachable: %s" % exc)
finally:
    conn.close()'
tcp_ok() {   # tcp_ok <address:port>: a TCP connection from devbox succeeds (0) or not (1)
    dev_run "timeout 15 python3 -c $(printf %q "$TCP_PY") ${1%:*} ${1##*:}" | command grep -q '^reachable'
}
tcp_fails() {   # tcp_fails <address:port>: the connection from devbox does NOT succeed
    dev_run "timeout 15 python3 -c $(printf %q "$TCP_PY") ${1%:*} ${1##*:}" | command grep -q '^unreachable'
}

started_at() {   # started_at <service>...: "<service>=<StartedAt>" per line
    node "for s in $*; do printf '%s=%s\\n' \"\$s\" \"\$(\$D inspect -f '{{.State.StartedAt}}' \"\$(cid \$s)\" </dev/null)\"; done"
}
wait_started_again() {   # wait_started_again "<before: service=StartedAt per line>" <service>...: each has started again
    local before=$1; shift
    local deadline=$((SECONDS + 180)) s old cur now ok
    while :; do
        now=$(started_at "$@"); ok=yes
        for s in "$@"; do
            old=$(printf '%s\n' "$before" | command grep "^$s=" | cut -d= -f2-)
            cur=$(printf '%s\n' "$now" | command grep "^$s=" | cut -d= -f2-)
            [ -n "$cur" ] && [ -n "$old" ] && [[ "$cur" > "$old" ]] || ok=no
        done
        [ "$ok" = yes ] && return 0
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 3
    done
}

restore_set() {   # the operator returns the previous set and the consumers start again
    if [ "$STAND_DELIVERY" = panel ]; then
        # The panel queues the three restarts and executes them seconds apart (measured on the stand,
        # 2026-12-17: 11 s, 22 s and 31 s after the answers). A return while the last one was still pending
        # handed the next scenario a sidecar that restarted in the middle of its attempt (S-M20-C2, batch M10).
        # The restore is over when the three services have started again.
        local before; before=$(started_at router vpn-corp1 vpn-corp2)
        manifest_push corp2 && wait_applied 180 && panel_call 200 restart_service router \
            && panel_call 200 restart_service vpn-corp1 && panel_call 200 restart_service vpn-corp2 \
            && wait_started_again "$before" router vpn-corp1 vpn-corp2
    else
        node "sudo -n cp \"\$R/tests/stand/p3v/profiles/corp2.yaml\" \"\$HP/services/vpn/manifests/corp2.yaml\" \
              && \$D restart \"\$(cid router)\" \"\$(cid vpn-corp1)\" \"\$(cid vpn-corp2)\" >/dev/null"
    fi
}

settle() {   # settle: keeper ok, corp1 up, corp2 awaiting the code, router healthy
    wait_for 240 5 bash -c '
        nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" \
        && nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\"" \
        && nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\"" \
        && nstate router | command grep -q "^running healthy"'
}

cleanup() {
    # The stand is left running with the previous set (whatever happened above).
    node '$D start "$(cid router)" "$(cid vpn-corp1)" "$(cid route-init)" >/dev/null 2>&1; true'
    restore_set >/dev/null 2>&1
    [ "$STAND_DELIVERY" = panel ] && panel_fini
    rm -rf "$TMPD"
}

[ "$STAND_DELIVERY" = panel ] && panel_init
scenario_begin S-M14-05 \
    "a failure at each stage (set, router, sidecar, route-init, readback) is a named refusal without a DIRECT fallback; the operator returns the previous set" \
    "Amendment A-8 (1) to D-004; runbook p3v-vpn.md section 7a; 65-tests-and-stand-a2.md section 1 (S-M14-05)"

precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the stand is up (keeper ok, corp1 up, corp2 awaiting the code, router healthy)" settle
DIRECT=$(nexec router sh -c "ip -4 route show default | awk '{print \$3}' | head -1")
[ -n "$DIRECT" ] || { echo "stand: the router has no default route; the DIRECT probe has no target" >&2; exit 2; }
step_note "DIRECT probe target" "the node's sshd on the router's own default gateway (outside every profile), port $DIRECT_PORT — read on the node, not written in the repository"
precondition "baseline: the matched endpoint is reachable through the tunnel, the direct one through DIRECT" \
    bash -c 'tcp_ok "$1" && tcp_ok "$2"' _ "$MATCHED" "$DIRECT:$DIRECT_PORT"
evidence baseline-routes.txt bash -c 'nexec devbox ip route get "$1"' _ "${MATCHED%%:*}"

# ---- stage "set": an invalid set is refused by name before anything starts
sed "$BAD_SED" "$STAND_DIR/profiles/corp2.yaml" >"$BAD"
if [ "$STAND_DELIVERY" = panel ]; then
    step "set (panel): the invalid manifest is loaded blind" bash -c '
        python3 "$1/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" --token-file "$TOKEN_FILE" \
            --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} --manifest "corp2=$2"' _ "$STAND_DIR" "$BAD"
    step_waits "set (panel): deploy accepted" 120 10 panel_call "201 202" deploy
    # A changed manifest value restarts nothing (measured on the stand, 2026-12-16): the set is read where
    # it is validated — at the start of the router and of the sidecars.
    step "set (panel): «Перезапустить сервис» router, vpn-corp1, vpn-corp2 (200): the new set is read at the start" \
        bash -c 'panel_call 200 restart_service router && sleep 12 && panel_call 200 restart_service vpn-corp1 && sleep 12 && panel_call 200 restart_service vpn-corp2'
    # The crash loop of the three services is refused by the agent's start watch: failed / agent_deferred.
    step_waits "set (panel): row settled; failed / agent_deferred by the crash loop of the router and both sidecars" 300 5 \
        bash -c 'row | row_field "r[\"apply_state\"][\"status\"] == \"deferred\" and r[\"apply_state\"][\"reason\"] == \"start_watch_failed\" and r[\"verdict\"][\"sync\"] == \"in-sync\" and r[\"verdict\"][\"health\"] == \"failed\" and r[\"verdict\"][\"reason\"] == \"agent_deferred\" and $ROW_SETTLED and all(s in $ROW_BAD for s in [\"router\", \"vpn-corp1\", \"vpn-corp2\"])" | command grep -qx true'
else
    step "set (local): the invalid manifest is written into the bundle, the consumers restart" node "
        sudo -n sh -c \"sed '$BAD_SED' \$R/tests/stand/p3v/profiles/corp2.yaml > \$HP/services/vpn/manifests/corp2.yaml\" \
        && \$D restart \"\$(cid router)\" \"\$(cid vpn-corp1)\" \"\$(cid vpn-corp2)\" >/dev/null && echo restarted"
fi
# A crash loop leaves no moment to exec into (measured on the stand, 2026-12-16): since the last refusal of a
# service nothing was started — the journal of the service says so.
refused_start() {   # refused_start <service> <reason>: the last run of the sidecar refused by name and started nothing
    local out; out=$(nlogs "$1" 300 | awk '/FATAL /{buf=""} {buf = buf $0 "\n"} END {printf "%s", buf}')
    printf '%s\n' "$out" | command grep -q "FATAL $2: " && ! printf '%s\n' "$out" | command grep -Eq 'driver started: pid|front listening on' \
        && echo "the last run of $1 refused (FATAL $2) and started no driver and no front"
}
step_waits "set: the sidecars refused by name (manifest-set) and started nothing" 180 5 bash -c 'refused_start vpn-corp1 manifest-set && refused_start vpn-corp2 manifest-set'
step_matching "set: the router refused the set by name" 'router-boot: FATAL: [a-z-]+: ' nlogs router
step "set: no DIRECT fallback — the matched address still routes through the router" via_router
step "set: the matched endpoint is unreachable (the tunnel is down, nothing is sent DIRECT)" tcp_fails "$MATCHED"
step "set: a direct endpoint outside every profile is still reached (DIRECT)" tcp_ok "$DIRECT:$DIRECT_PORT"
step "operator: the previous set is returned" restore_set
step "set restored: the stand settles again" settle
step "set restored: the matched endpoint is reachable again" tcp_ok "$MATCHED"

# ---- stage "router": the router is down — the keeper waits, the client names it, nothing is DIRECT
step "router: stopped by the operator (failure injection)" node '$D stop "$(cid router)" >/dev/null && echo stopped'
step_waits "router: the keeper reports waiting for the router (named line)" 90 5 bash -c 'nlogs route-init 50 | command grep -q "route-init: waiting for the router"'
step_matching "router: the client names the unreachable control point (ERROR router-unreachable, exit 1)" \
    'ERROR router-unreachable' bash -c 'dev_run "g9s-vpn status" 2>&1 || true'
step "router: no DIRECT fallback — the matched address still routes through the router" via_router
step "router: the matched endpoint is unreachable (everything is through the router; nothing bypasses it)" tcp_fails "$MATCHED"
step "router: started again" node '$D start "$(cid router)" >/dev/null && echo started'
step_waits "router: healthy again" 180 5 bash -c 'nstate router | command grep -q "^running healthy"'
step "router restored: the keeper is ok again" bash -c 'nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'

# ---- stage "sidecar": a sidecar is down — NOT_RUNNING, its routed addresses stay through the router
step "sidecar: vpn-corp1 stopped (failure injection)" node '$D stop "$(cid vpn-corp1)" >/dev/null && echo stopped'
step_matching "sidecar: the client reports NOT_RUNNING (exit 4) and names corp1 unreachable" \
    'corp1 unreachable' bash -c 'dev_run "g9s-vpn status" 2>&1 || true'
step "sidecar: the matched endpoint is unreachable (no DIRECT fallback for a dead tunnel)" tcp_fails "$MATCHED"
step "sidecar: a direct endpoint outside every profile is still reached (DIRECT)" tcp_ok "$DIRECT:$DIRECT_PORT"
step "sidecar: no DIRECT fallback — the matched address still routes through the router" via_router
step "sidecar: started again" node '$D start "$(cid vpn-corp1)" >/dev/null && echo started'
step_waits "sidecar restored: corp1 is up" 180 5 bash -c 'nexec vpn-corp1 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"up\""'

# ---- stage "route-init": the owner replaces its netns (a restart of devbox) — the keeper notices by name and returns
RI_BEFORE=$(ninspect route-init '{{.RestartCount}}')
step "route-init: devbox restarted (its netns is replaced)" node '$D restart "$(cid devbox)" >/dev/null && echo restarted'
# The count is waited for first: an orphan line is also in the journal of the keeper's earlier runs, so the
# journal alone says "exited" before anything happened on this restart (the stand, 2026-12-16).
step_waits "route-init: the restart policy brought the keeper back (RestartCount grew)" 120 3 \
    bash -c '[ "$(ninspect route-init "{{.RestartCount}}")" -gt "$1" ] && echo "RestartCount: $1 -> $(ninspect route-init "{{.RestartCount}}")"' _ "$RI_BEFORE"
step_matching "route-init: the keeper logged the orphaning (exit 3) right before that restart" 'route-init: orphaned: the owner replaced its network namespace' \
    bash -c 'nlogs route-init 12'
step_waits "route-init restored: keeper ok, devbox healthy" 240 5 bash -c '
    nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true" && nstate devbox | command grep -q "^running healthy"'

# ---- stage "readback": the namespace drifts under the keeper — it disagrees by name and repairs
# devbox has no NET_ADMIN by design: the injection is made from the host into the namespace of devbox.
step "readback: the fwmark rule 100 removed under the keeper (failure injection)" \
    node 'p=$($D inspect -f "{{.State.Pid}}" "$(cid devbox)"); [ "$p" -gt 0 ] && sudo -n nsenter -t "$p" -n ip rule del pref 100 && echo "rule 100 removed in the namespace of devbox"'
step_waits "readback: the keeper disagrees by name and runs enable again" 120 5 \
    bash -c 'nlogs route-init 100 | command grep -q "route-init: readback disagrees"'
step_waits "readback: the fwmark rule 100 is back" 120 3 bash -c 'nexec devbox ip rule show | command grep -q "^100:"'
step "readback restored: keeper ok" bash -c 'nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'

# ---- the previous set, read back
step_matching "the previous set is the effective one: corp1 up, corp2 awaiting the code" \
    'corp1 up - ok' bash -c 'dev_run "g9s-vpn status" 2>&1 || true'
if [ "$STAND_DELIVERY" = panel ]; then
    # The injections by hand (the router and the sidecar stopped and started outside the panel) left their trace
    # in the apply state of the row (start_watch_failed: measured on the stand, 2026-12-16): the operator's
    # «Развернуть» after the repair brings the row back to the declared state.
    step "row: «Развернуть» after the repair (201 or 202)" bash -c 'sleep 15; panel_call "201 202" deploy'
    step "row: applied and degraded by waiting for the code (final)" wait_applied_degraded 300 vpn-corp2
fi
evidence final-routes.txt bash -c 'nexec devbox ip route get "$1"' _ "${MATCHED%%:*}"
