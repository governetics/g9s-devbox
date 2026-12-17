#!/bin/bash
# S-M14-G1 — Growth of the set on the Path A stand: profile C (corp3) joins
# A and B while they run. The container id and the netns of devbox and the
# ids of the existing sidecars do not change; the router is recreated; the
# new manifest reaches the existing consumers as a new file; the row is
# "applied, degraded by waiting for the code" (corp2 is the OTP profile).
# Amendment A-6 (3) to D-004 ("Открытое": growth); design/63-path-a-delivery.md
# §6; 65-tests-and-stand-a2.md §1. Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M14-G1 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() { panel_fini; }

snapshot() {   # snapshot: "<service> <id> <image id>" per line + the netns identity of devbox
    node 'for s in devbox vpn-corp1 vpn-corp2 router; do echo "$s $(cid $s) $($D inspect -f "{{.Image}}" "$(cid $s)")"; done; echo "devbox-netns $($D exec "$(cid devbox)" readlink /proc/1/ns/net </dev/null)"'
}

panel_init
scenario_begin S-M14-G1 \
    "growth of the set through the panel: devbox id and netns and the ids of the existing sidecars survive the addition of profile C; the router is recreated; the row is applied and degraded by waiting for the code" \
    "Amendment A-6 (3) to D-004; 63-path-a-delivery.md section 6; 65-tests-and-stand-a2.md section 1 (S-M14-G1)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the stand project is deployed with the set {corp1, corp2}" panel_call 200 get_config
precondition "corp3 is not yet a service of the stand" bash -c '[ -z "$(ncid vpn-corp3)" ]'
precondition "the template of the generation {corp1, corp2, corp3} exists" test -f "$STAND_PA_TEMPLATE_ABC"
# The row after the growth must be "degraded by waiting for the code": the OTP profile is returned to awaiting
# first — a preceding scenario may have entered the code (the row would be converged, and the step would wait
# in vain; found on the stand, 2026-12-17).
precondition "the OTP sidecar is returned to awaiting-otp after the preceding scenario" node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'

# 1. the snapshot before
evidence snapshot-before.txt snapshot
BEFORE=$(node 'echo "$(cid devbox) $($D exec "$(cid devbox)" readlink /proc/1/ns/net </dev/null) $(cid vpn-corp1) $(cid vpn-corp2)"')
ROUTER_BEFORE=$(ncid router)

# 2. C joins: template, keys, deploy
step "the template of the project becomes the generation {corp1, corp2, corp3} (200)" panel_call 200 patch_template "$STAND_PA_TEMPLATE_ABC"
step "row configured with the image key of C (200)" \
    panel_call 200 configure_row "$(STAND_PA_TEMPLATE=$STAND_PA_TEMPLATE_ABC row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
step "the manifest of C is loaded blind (PUSHED, exit 0)" manifest_push corp3
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: applied and degraded by waiting for the code — only vpn-corp2 unhealthy" wait_applied_degraded 300 vpn-corp2
evidence row-after-growth.txt row
evidence snapshot-after.txt snapshot

# 3–4. the two snapshots: what growth touched and what it left alone
AFTER=$(node 'echo "$(cid devbox) $($D exec "$(cid devbox)" readlink /proc/1/ns/net </dev/null) $(cid vpn-corp1) $(cid vpn-corp2)"')
step "devbox: same container id and same netns; vpn-corp1 and vpn-corp2: same container ids" bash -c '[ "$1" = "$2" ] && echo "unchanged: $2"' _ "$BEFORE" "$AFTER"
step "the router was recreated (its definition changed: a new proxy network and set descriptor)" \
    bash -c '[ -n "$1" ] && [ "$1" != "$2" ] && echo "router id before: $1, after: $2"' _ "$ROUTER_BEFORE" "$(ncid router)"
step_matching "the router is healthy again" '^running healthy [0-9]+$' nstate router
step_matching "sidecar C is up (dummy, no OTP)" '"state": "up"' nexec vpn-corp3 cat /run/g9s-vpn/state.json
# The id of a manifest is the indented key under `profile:`; the control targets are written as compact JSON
# (no space after the colon). Both patterns were wrong on the first run (2026-12-17): the files were there.
step_matching "the manifest of C reached the existing sidecar vpn-corp1 as a new file" '^  id: corp3$' nexec vpn-corp1 cat /etc/g9s/files/vpn-manifest-corp3
step_matching "the manifest of C reached the router" '^  id: corp3$' nexec router cat /etc/g9s/files/vpn-manifest-corp3
step_matching "the router's control targets name three profiles" '"id": ?"corp3"' nexec router cat /run/g9s-mihomo/ctl-targets.json
step_matching "the keeper is still ok in the same netns" '"ok": true' nexec route-init /usr/local/bin/route-init-entrypoint.sh status
step_note "what the panel did" "recorded in snapshot-before.txt / snapshot-after.txt: ids and images of devbox, vpn-corp1, vpn-corp2, router before and after the growth"
