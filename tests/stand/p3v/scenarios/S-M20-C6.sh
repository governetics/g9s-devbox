#!/bin/bash
# S-M20-C6 — The client in an installation WITHOUT the VPN variant (the
# Path A stand on its base template — the first deploy of a fresh tree):
# `g9s-vpn status` says the VPN is not enabled and exits 5; the client
# configuration file does not exist.
# Amendment A-7 (1) to D-004; 61-control-plane.md §2.3, §7;
# 65-tests-and-stand-a2.md §1 (S-M20-C6). Delivery: panel (base template).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M20-C6 runs against the panel stand on its BASE template (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() { panel_fini; }

panel_init
scenario_begin S-M20-C6 \
    "the client without the VPN variant: g9s-vpn status says the VPN is not enabled, exit 5; no client configuration file" \
    "Amendment A-7 (1) to D-004; 61-control-plane.md sections 2.3 and 7; 65-tests-and-stand-a2.md section 1 (S-M20-C6)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the project is on the BASE template: no router, no sidecar, no route-init on the node" \
    node 'for s in router route-init vpn-corp1 vpn-corp2; do [ -z "$(cid $s)" ] || { echo "$s runs: the stand is on a VPN template"; exit 1; }; done; echo base-only'
precondition "the base deployment converged and SSH to devbox works" bash -c 'wait_converged 300 && dev_run "echo ssh-ok"'

step_matching "the client file /etc/g9s-devbox/vpn.conf does not exist" '^absent$' \
    dev_run 'test -e /etc/g9s-devbox/vpn.conf && echo present || echo absent'
step "g9s-vpn status: the VPN is not enabled, exit 5" \
    bash -c 'out=$(dev_run "g9s-vpn status; echo rc=\$?" | tr -d "\r"); echo "$out"; printf "%s\n" "$out" | command grep -q "^g9s-vpn: VPN is not enabled in this installation$" && printf "%s\n" "$out" | command grep -q "^rc=5$"'
step_matching "the image carries the client (0755, root) — it only has nothing to talk to" 'root root .* /usr/local/bin/g9s-vpn$' \
    dev_run 'ls -l /usr/local/bin/g9s-vpn'
step_matching "the client compiles in the image of the stand" '^ok$' dev_run 'python3 -I -c "import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True, cfile=\"/tmp/g9svpn.pyc\"); print(\"ok\")" /usr/local/bin/g9s-vpn'
