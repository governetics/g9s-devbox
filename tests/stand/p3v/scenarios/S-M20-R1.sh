#!/bin/bash
# S-M20-R1 — «Снять с узла» and the repeated deployment: the SSH identity
# (host key) and the host tree survive; a «Развернуть» without the files is
# refused BEFORE any container (422 required_missing, visible); after the
# operator's load the row is "applied + degraded by the code", the code makes
# corp2 healthy; only the intentionally unreachable corpcred keeps the row
# degraded, SSH answers with the same host key.
# Amendment A-8 (4) to D-004; RB-A2-02; 63-path-a-delivery.md §8;
# 65-tests-and-stand-a2.md §1 (S-M20-R1). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M20-R1 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh
STAND_PA_TEMPLATE=$STAND_PA_TEMPLATE_ABCRED

cleanup() { panel_fini; }
hostkey() { dev_run 'cat /etc/ssh/ssh_host_ed25519_key.pub' | tr -d '\r'; }
tree() { node 'sudo -n find "$HP/services" -maxdepth 3 | sort' </dev/null; }

panel_init
scenario_begin S-M20-R1 \
    "«Снять с узла» and the repeated deployment: identity and host tree survive, a deploy without the files is refused visibly before any container, after the load the row is applied + degraded, the code makes corp2 healthy; only the intentionally unreachable corpcred keeps the row degraded, the same host key" \
    "Amendment A-8 (4) to D-004; RB-A2-02; 63-path-a-delivery.md section 8; 65-tests-and-stand-a2.md section 1 (S-M20-R1)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the row is applied; corp2 awaits the code and corpcred is intentionally unreachable; SSH works" \
    bash -c 'wait_applied_degraded 300 "vpn-corp2 vpn-corpcred" && dev_run "echo ssh-ok"'

# 1. the matrix before
HOSTKEY_BEFORE=$(hostkey)
step "a marker file in the home of dev" dev_run 'echo r1-marker > "$HOME/r1-marker" && cat "$HOME/r1-marker"'
evidence tree-before.txt tree
evidence hostkey-before.txt bash -c 'echo "$1"' _ "$HOSTKEY_BEFORE"

# 2–3. «Снять с узла»: containers and networks go; the tree, the identity, the state directory and the marker stay
step "«Снять с узла» (200)" panel_call 200 remove_from_node
step_waits "containers and networks of the project are gone" 120 5 node '$D ps -a --filter "label=com.docker.compose.project=$P" -q | command grep -q . && exit 1; $D network ls --filter "label=com.docker.compose.project=$P" -q | command grep -q . && exit 1; echo gone'
step "the host tree is still there: the identity marker, the state directory with its two records, home with the marker file" \
    node 'test -f "$HP/system/identity" && test -f "$HP/services/vpn/route-init/readiness.json" && test -f "$HP/home/r1-marker" && echo kept'
evidence tree-after-removal.txt tree

# 4. «Развернуть» without the files: the visible refusal BEFORE any container
step_matching "«Развернуть» without the files: 422 required_missing names the missing keys" 'required_missing' panel_call 422 deploy
evidence deploy-without-files.txt bash -c 'deploy; panel_show'
step "no container of the project was started by the refused deploy" node '$D ps -a --filter "label=com.docker.compose.project=$P" -q | command grep -q . && exit 1; echo none'

# 5. the operator's way back (measured on the stand: after «Снять с узла» the node has no row —
#    the project is assigned again, the values are entered again, the files are loaded again),
#    «Развернуть», applied + degraded, the code, only corpcred remains unhealthy, the same host key
step "the project is assigned to the node again and the operator enters the values of the row (the form; 200)" panel_call 200 row_restored
step "the operator loads all manifests, the driver config and credentials again" \
    bash -c 'python3 "$1/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" \
        --token-file "$TOKEN_FILE" --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} \
        --manifest "corp1=$1/profiles/corp1.yaml" --manifest "corp2=$1/profiles/corp2.yaml" \
        --manifest "corpcred=$1/credentials/corpcred.yaml" --driver-config "corpcred=$1/credentials/corpcred.conf" \
        --auth "corpcred=$STAND_PA_CRED_AUTH"' _ "$STAND_DIR"
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: applied; corp2 awaits the code and corpcred remains intentionally unhealthy" \
    wait_applied_degraded 300 "vpn-corp2 vpn-corpcred"
step_waits "SSH answers again" 180 5 dev_run 'echo ssh-ok'
step "the host key is the same (the SSH identity survived)" bash -c '[ "$(hostkey)" = "$1" ] && echo "host key unchanged"' _ "$HOSTKEY_BEFORE"
step "the marker file survived in the home of dev" dev_run 'cat "$HOME/r1-marker"'
step "g9s-vpn connect corp2 from the real SSH terminal: CONNECTED" \
    bash -c 'otp_connect corp2 200 >"$1"; cat "$1" | tail -n 2; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
step "row: after the code only the intentionally unreachable corpcred remains unhealthy" \
    wait_applied_degraded 240 vpn-corpcred
