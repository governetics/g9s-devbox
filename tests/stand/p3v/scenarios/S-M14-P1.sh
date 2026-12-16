#!/bin/bash
# S-M14-P1 — Deploy through the panel on the Path A stand: privileged
# attributes, static address and shared netns of the real containers; barrier
# and readback on the real netns; images by digest (immutable per-driver
# images); awaiting-otp visible on the project row; no manual step on the
# node beyond the base installation in the delivery.
# Amendment A-8 (3) to D-004; RB-A2-03 (design/66-review-deltas-a2.md);
# design/65-tests-and-stand-a2.md §1. Delivery: panel (Path A stand).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M14-P1 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() { panel_fini; }

image_check() {   # image_check <service> <declared reference>: the container runs exactly the declared image
    local svc=$1 ref=$2 config image id
    config=$(ninspect "$svc" '{{.Config.Image}}') || return 1
    image=$(ninspect "$svc" '{{.Image}}') || return 1
    id=$(node "\$D image inspect $(printf '%q' "$ref") --format '{{.Id}}' </dev/null") || return 1
    echo "declared: $ref"
    echo "container Config.Image: $config"
    echo "container Image: $image"
    echo "image Id the declared reference resolves to: $id"
    case $ref in
        *@sha256:*) [ "$image" = "${ref#*@}" ] && echo "the container Image IS the declared digest" \
            || echo "note: the container Image is not the declared digest literally (image id vs repository digest) — compared through the resolved reference" ;;
    esac
    [ "$config" = "$ref" ] && [ "$image" = "$id" ]
}

panel_init
scenario_begin S-M14-P1 \
    "Deploy through the panel: privileged attributes, static IP, shared netns, barrier and readback on the real netns; images by digest; awaiting-otp on the row; no manual step beyond the base installation" \
    "Amendment A-8 (3) to D-004; RB-A2-03; 65-tests-and-stand-a2.md section 1 (S-M14-P1)"

# 1. the project, the node, the keys. The tree was prepared and started once by
#    the base template (README, "Path A stand"): the identity marker is there.
precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the stand project exists on the panel (base deployment done)" panel_call 200 get_config
precondition "the host tree of the stand carries the identity marker (first boot done by the base template)" \
    node 'test -f "$HP/system/identity"'
step "template of the project switched to with-vpn-panel (200)" panel_call 200 patch_template "$STAND_PA_TEMPLATE"
step "row configured: the declared variables and the operator files (200)" \
    panel_call 200 configure_row "$(row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
step "manifests of the stand set loaded blind by the loader (PUSHED, exit 0)" manifest_push corp1 corp2
step_waits "deploy accepted (201 or 202; 409 recent_apply retried)" 120 10 panel_call "201 202" deploy
step "row: applied and degraded by waiting for the code — only vpn-corp2 unhealthy (RB-A2-03)" wait_applied_degraded 300 vpn-corp2
evidence row-before-code.txt row
evidence containers.txt node svcs
evidence row-unhealthy-before-code.txt row_unhealthy

# 3. evidence by reading (docker on the node reads; the delivery used the API only)
# The engine lists the capabilities in its own order and with the CAP_ prefix (found on the stand:
# ["CAP_NET_ADMIN","CAP_NET_BIND_SERVICE","CAP_SETGID","CAP_SETUID"]): the step compares the set.
step_matching "router: NET_ADMIN + NET_BIND_SERVICE + SETGID + SETUID (RB-A2-09; the set, whatever the order and the spelling)" \
    '^NET_ADMIN NET_BIND_SERVICE SETGID SETUID$' \
    bash -c 'ninspect router "{{json .HostConfig.CapAdd}}" | tr -d "[]\"" | tr "," "\n" | sed "s/^CAP_//" | LC_ALL=C sort | paste -sd" " -'
step_matching "router: the TUN device" '/dev/net/tun' ninspect router '{{json .HostConfig.Devices}}'
step_matching "router: ip_forward sysctl" '"net.ipv4.ip_forward":"1"' ninspect router '{{json .HostConfig.Sysctls}}'
step_matching "router: the static transit address" "(^| )$(printf '%s' "$VPN_ROUTER_TRANSIT_IP" | sed 's/\./\\./g')( |\$)" \
    ninspect router '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}'
step "route-init shares the netns of devbox" \
    bash -c 'mode=$(ninspect route-init "{{.HostConfig.NetworkMode}}"); id=$(ncid_full devbox); echo "NetworkMode of route-init: $mode; id of devbox: $id"; [ -n "$id" ] && [ "$mode" = "container:$id" ]'
step_matching "keeper status is ok on the real netns" '"ok": true' nexec route-init /usr/local/bin/route-init-entrypoint.sh status
step_matching "devbox journal: the route barrier passed" 'route barrier: passed' nlogs devbox
# The inbound half of the SSH return path (found on the stand, 2026-12-16): the kernel checks every
# arriving packet against the way back to its source; with a strict reverse-path filter it drops each
# SSH packet that arrives on the original device from beyond its subnet as soon as the default route
# leaves through the router — the terminal of the operator is closed while on-link sessions work.
# The value is the namespace's from its birth: the with-vpn variants carry one sysctl on devbox
# (/proc/sys is read-only inside the container — the stand: EROFS); route-init refuses a strict one
# before the default changes; the barrier reads it back.
step_matching "devbox: the service carries one namespaced sysctl — the devices are born with the loose check" \
    '"net.ipv4.conf.default.rp_filter":"2"' ninspect devbox '{{json .HostConfig.Sysctls}}'
step_matching "devbox journal: the barrier read the reverse-path filter of the original device" \
    'route barrier: passed .*reverse-path filter [02] on [A-Za-z0-9_.-]+;' nlogs devbox
step "devbox: the reverse-path filter of the original device is not strict (the kernel takes the stricter of 'all' and the device)" \
    bash -c 'dev=$(nexec devbox cat /var/lib/devbox/services/vpn/route-init/readiness.json | python3 -c "import json, sys; print(json.load(sys.stdin)[\"orig\"][\"dev\"])") || exit 1
             all=$(nexec devbox cat /proc/sys/net/ipv4/conf/all/rp_filter | tail -n 1); mine=$(nexec devbox cat "/proc/sys/net/ipv4/conf/$dev/rp_filter" | tail -n 1)
             echo "rp_filter (the device of the original default is $dev): all=$all $dev=$mine (1 is strict; the kernel takes the stricter)"
             case "$all$mine" in *[!0-2]*|"") exit 1 ;; esac
             rpf=$all; [ "$mine" -le "$rpf" ] || rpf=$mine; echo "effective: $rpf"; [ "$rpf" != 1 ]'
step "inbound SSH in the enabled state: the banner through the published endpoint, asked from the node" \
    bash -c 'out=$(node "(sleep 2) | timeout 6 nc $(printf "%q " "$1") $(printf "%q " "$2") 2>/dev/null | head -n 1" </dev/null | tail -n 1); echo "banner: [$out]"; [[ "$out" == SSH-2.0-* ]]' _ "$STAND_DEV_SSH_HOST" "$STAND_DEV_SSH_PORT"
step "SSH terminal of devbox in the enabled state: a command of the dev user runs through the published endpoint" \
    dev_run 'id -un && g9s-vpn status; true'
step_matching "devbox: the client configuration was materialized from the runtime router address" \
    "^G9S_VPN_ROUTER_IP=$VPN_ROUTER_TRANSIT_IP\$" nexec devbox cat /etc/g9s-devbox/vpn.conf
step_matching "devbox: the control port of the client configuration" '^G9S_VPN_CTL_PORT=9900$' nexec devbox cat /etc/g9s-devbox/vpn.conf

# 4. images by digest (RB-A2-03): (a) the panel applied the references; (b) each
#    container runs exactly its declared image; (c) the rebuild of ONE driver and
#    the change of its variable alone leave the other services' images and ids.
step "image of devbox" image_check devbox "$STAND_PA_DEVBOX_IMAGE"
step "image of the router" image_check router "$STAND_PA_ROUTER_IMAGE"
step "image of route-init" image_check route-init "$STAND_PA_ROUTE_INIT_IMAGE"
step "image of vpn-corp1" image_check vpn-corp1 "$STAND_PA_CORP1_IMAGE"
step "image of vpn-corp2" image_check vpn-corp2 "$STAND_PA_CORP2_IMAGE"
evidence ids-before-rebuild.txt node 'for s in devbox router route-init vpn-corp1 vpn-corp2; do echo "$s $(cid $s) $($D inspect -f "{{.Image}}" "$(cid $s)")"; done'
# The rebuild is preparation on the node (host shell), not a step of the delivery.
IDS_SCRIPT='for s in devbox router route-init vpn-corp1; do printf "%s %s %s\n" "$s" "$(cid $s)" "$($D inspect -f "{{.Image}}" "$(cid $s)")"; done'
evidence ids-services-before-rebuild.txt node "$IDS_SCRIPT"
evidence rebuild-dummy.log node 'cd "$R" && DOCKER="$D" scripts/vpn-build-images.sh --only dummy --tag stand-rebuilt 2>&1'
REBUILT=$(node "\$D image inspect g9s-devbox-vpn-dummy:stand-rebuilt --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}none{{end}}' </dev/null" | tail -n 1)
if [ -n "$REBUILT" ] && [ "$REBUILT" != none ]; then
    step "row: only VPN_CORP2_IMAGE points at the rebuilt driver (200)" \
        panel_call 200 configure_row "$(STAND_PA_CORP2_IMAGE_OVERRIDE=$REBUILT row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
    step_waits "deploy after the rebuild accepted" 120 10 panel_call "201 202" deploy
    step "row: applied and degraded again" wait_applied_degraded 300 vpn-corp2
    step "after the rebuild: devbox, router, route-init and vpn-corp1 keep their container ids and images" \
        bash -c 'node "$1" >"$2"; diff "$3" "$2" && echo "unchanged: devbox, router, route-init, vpn-corp1"' _ "$IDS_SCRIPT" \
        "$STAND_EVIDENCE/$SCEN_NAME/ids-services-after-rebuild.txt" "$STAND_EVIDENCE/$SCEN_NAME/ids-services-before-rebuild.txt"
    step "after the rebuild: vpn-corp2 runs the rebuilt image" image_check vpn-corp2 "$REBUILT"
else
    step_not_proven "rebuild of one driver by digest (step c)" \
        "the engine keeps no repository digest for the locally rebuilt image on this node; a digest reference of a rebuilt driver needs a registry push — the named limit of RB-A2-03 (proven at the first publish)"
fi

# Kill-switch of a sidecar on the kernel: the real listing replaces the
# hand-written rule line of tests/fixtures/p3v/d/golden/killswitch-corp1.listing.nft.
evidence killswitch-corp1.listing.nft nexec vpn-corp1 nft list table inet g9s_ks
step_matching "kill-switch: the control-port rule admits the proxy subnet only (9900 = CTL_PORT)" \
    "iifname \"eth[0-9]+\" ip saddr 100\\.100\\.201\\.0/24 tcp dport 9900 (counter packets [0-9]+ bytes [0-9]+ )?accept" \
    nexec vpn-corp1 nft list table inet g9s_ks
step "kill-switch: exactly one rule names the control port" bash -c '[ "$(nexec vpn-corp1 nft list table inet g9s_ks | command grep -c "dport 9900")" = 1 ]'

# 5. the code from a real SSH terminal; the row converges only afterwards
step "g9s-vpn connect corp2 from the real SSH terminal: CONNECTED" \
    bash -c 'otp_connect corp2 200 >"$1"; cat "$1"; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
step "row: converged after the code" wait_converged 240
evidence row-after-code.txt row
evidence killswitch-corp2.listing.nft nexec vpn-corp2 nft list table inet g9s_ks
step_note "delivery journal" "the steps above called the panel API (panel: ... lines) and docker on the node for reading only; the image rebuild is preparation, outside the delivery"
