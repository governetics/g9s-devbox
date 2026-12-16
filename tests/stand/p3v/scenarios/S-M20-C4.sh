#!/bin/bash
# S-M20-C4 — The control points are reachable only from their declared
# networks and only by their declared callers; the least privileges of the
# router's control process read back. 1) devbox -> router: ok; 2) devbox ->
# a sidecar: unreachable; 3) sidecar B -> sidecar A: unreachable; 4) the
# router's control address from the project default network: rejected (the
# counter of the kernel rule grows); 5) /proc/<pid>/status of router_ctl
# (uid 65534, CapEff 0, NoNewPrivs); 6) `ip rule add` as 65534 in the router:
# refused; 7) the ruleset of the router is the designed one.
# Amendment A-7 (2) (7) to D-004; B-A2-03; RB-A2-09; 61-control-plane.md §1,
# §3; 65-tests-and-stand-a2.md §1 (S-M20-C4). Delivery: both.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh

TCP_PY='import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3).close()
    print("reachable")
except OSError as exc:
    print("unreachable: %s" % exc)'
tcp_probe() { nexec "$1" python3 -c "$TCP_PY" "$2" "$3"; }   # tcp_probe <container service> <address> <port>
cleanup() { return 0; }   # the scenario changes nothing: it reads and probes

counter() { nexec router nft list chain inet g9s_router input | command grep -E 'dport 9900 counter' | sed -E 's/.*packets ([0-9]+) bytes.*/\1/'; }

scenario_begin S-M20-C4 \
    "the control points accept only their declared callers from their declared networks (devbox -> router only; no path to a sidecar; a reject counter for the rest); the control process of the router is uid 65534 without capabilities" \
    "Amendment A-7 (2) (7) to D-004; B-A2-03; RB-A2-09; 61-control-plane.md sections 1 and 3; 65-tests-and-stand-a2.md section 1 (S-M20-C4)"

precondition "the stand is up (router healthy, keeper ok)" bash -c '
    nstate router | command grep -q "^running healthy" && nexec route-init /usr/local/bin/route-init-entrypoint.sh status | command grep -q "\"ok\": true"'

# 1) devbox -> the router's control point: answers
# ctl_get prints the body of the answer (the status is its exit code): the stand, 2026-12-16.
step_matching "1) from devbox the router's control point answers (the aggregate of the router, uid 65534)" \
    '"component": "router", "ctl_uid": 65534' ctl_get /status
# 2) devbox -> a sidecar's control point: unreachable
step_matching "2) from devbox the sidecar's control point (100.100.202.3:9900) is unreachable" '^unreachable' tcp_probe devbox 100.100.202.3 9900
step_matching "2) the sidecar's front (100.100.202.3:1080) is not reachable from devbox either (only through the router)" '^unreachable' tcp_probe devbox 100.100.202.3 1080
# 3) sidecar B -> sidecar A: unreachable
step_matching "3) from vpn-corp2 the control point of vpn-corp1 (100.100.201.3:9900) is unreachable" '^unreachable' tcp_probe vpn-corp2 100.100.201.3 9900
step_matching "3) from vpn-corp2 the router's control point (transit address) is unreachable" '^unreachable' tcp_probe vpn-corp2 "$VPN_ROUTER_TRANSIT_IP" 9900
# 4) the router's control address from another network of the project: rejected by the kernel, the counter grows.
#     Found on the stand (2026-12-16): the engine isolates its bridge networks from each other — from the project
#     default network the packet never reaches the router (three probes time out, the counter stays). To reach
#     the router through a non-transit interface the throwaway container is given a route to the transit
#     address through the router's own address on that network; the plain probe is proven unreachable after.
C0=$(counter)
RIP=$(ninspect router "{{with index .NetworkSettings.Networks \"${STAND_PROJECT}_default\"}}{{.IPAddress}}{{end}}")
step "4) from the project default network, routed through the router's own address there (a throwaway container with the router image), the control point is probed" \
    node "\$D run --rm --cap-add NET_ADMIN --network \"\${P}_default\" --entrypoint sh \"$VPN_ROUTER_IMAGE\" -c 'ip route add $VPN_ROUTER_TRANSIT_IP/32 via $RIP; python3 -c \"import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print(1)
except OSError:
    print(0)\" $VPN_ROUTER_TRANSIT_IP 9900; echo probe-rc=\$?' </dev/null"
step "4) the kernel rejected it: the counter of the rule `control point from another source` grew" \
    bash -c 'c1=$(counter); echo "counter: $1 -> $c1"; [ "$c1" -gt "${1:-0}" ]' _ "$C0"
step_matching "4) from the project default network without that route the packet does not reach the router (the engine isolates its bridge networks): unreachable" \
    '^unreachable' node "\$D run --rm --network \"\${P}_default\" --entrypoint python3 \"$VPN_ROUTER_IMAGE\" -c $(printf %q "$TCP_PY") \"$VPN_ROUTER_TRANSIT_IP\" 9900 </dev/null"
evidence router-input-chain.txt nexec router nft list chain inet g9s_router input
# 5) the control process of the router: uid 65534, no capabilities, no new privileges
evidence router-ctl-status.txt nexec router sh -c 'for p in /proc/[0-9]*; do tr "\\000" "\\n" < "$p/cmdline" 2>/dev/null | command grep -qx /usr/local/lib/g9svpn/router/router_ctl.py && { echo "pid ${p#/proc/}"; grep -E "^(Name|Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs):" "$p/status"; }; done'
step_matching "5) router_ctl: uid and gid 65534" 'Uid:[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534' nexec router sh -c 'for p in /proc/[0-9]*; do tr "\\000" "\\n" < "$p/cmdline" 2>/dev/null | command grep -qx /usr/local/lib/g9svpn/router/router_ctl.py && grep -E "^(Uid|Gid):" "$p/status"; done'
step_matching "5) router_ctl: CapEff is empty" 'CapEff:[[:space:]]+0000000000000000([[:space:]]|$)' \
    nexec router sh -c 'for p in /proc/[0-9]*; do tr "\\000" "\\n" < "$p/cmdline" 2>/dev/null | command grep -qx /usr/local/lib/g9svpn/router/router_ctl.py && grep -E "^Cap(Eff|Prm|Inh):" "$p/status"; done'
step_matching "5) router_ctl: the start line of the journal names uid, gid, cap_eff and the listener" \
    "router-ctl: uid=65534 gid=65534 cap_eff=0000000000000000 listen=$VPN_ROUTER_TRANSIT_IP:9900" nlogs router 500
# 6) a route change as 65534 inside the router: refused
step_fails_matching "6) ip rule add as 65534 in the router: refused (no NET_ADMIN after the drop)" 'Operation not permitted|denied' \
    nexec router --user 65534 ip rule add pref 9999 table main
# 7) the ruleset is the designed one
step_matching "7) router input: the control port is accepted from the transit interface to the router address only" \
    "iifname \"eth[0-9]+\" ip daddr $VPN_ROUTER_TRANSIT_IP tcp dport 9900 accept" nexec router nft list table inet g9s_router
step_matching "7) sidecar kill-switch: the control port is accepted from the proxy interface inside the proxy subnet only" \
    "iifname \"eth[0-9]+\" ip saddr 100\\.100\\.202\\.0/24 tcp dport 9900 accept" nexec vpn-corp2 nft list table inet g9s_ks
step_matching "7) a stranger at the sidecar's control point gets the kernel reject (403 peer-rejected is the application half, tested in the suite)" \
    'counter packets [0-9]+ bytes [0-9]+ reject' nexec vpn-corp2 nft list chain inet g9s_ks input
