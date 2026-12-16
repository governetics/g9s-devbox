#!/bin/bash
# S-M20-P1 — A credentials file of the Path A stand (the generation
# {corp1, corp2, corpcred}: the profile with an unreachable endpoint) is
# visible to its own sidecar only, read-only: /etc/g9s/files/vpn-cred-corpcred-auth
# exists in vpn-corpcred (root:root 0600, on a read-only mount), and is
# absent in the router, in vpn-corp2 and in devbox; `docker inspect` mounts
# are the evidence.
# Amendment A-6 (2) to D-004; 63-path-a-delivery.md §1;
# 65-tests-and-stand-a2.md §1 (S-M20-P1). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M20-P1 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() { panel_fini; }
KEY=vpn-cred-corpcred-auth

panel_init
scenario_begin S-M20-P1 \
    "a credentials file is visible to its own sidecar only (present, root:root 0600, read-only there; absent in the router, the other sidecar and devbox); the mounts prove it" \
    "Amendment A-6 (2) to D-004; 63-path-a-delivery.md section 1; 65-tests-and-stand-a2.md section 1 (S-M20-P1)"

precondition "the panel API answers for the node row" panel_call 200 node_get
step "the template becomes the generation {corp1, corp2, corpcred} (200)" \
    panel_call 200 patch_template "$STAND_PA_TEMPLATE_ABCRED"
step "keys outside the credentials generation are pruned (200)" \
    panel_call 200 row_prune "$STAND_PA_TEMPLATE_ABCRED"
step "row configured for the credentials generation (200)" \
    panel_call 200 configure_row "$(STAND_PA_TEMPLATE=$STAND_PA_TEMPLATE_ABCRED row_env_file)" \
        "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
step "all manifests and the credentials driver files are loaded blind" \
    bash -c 'python3 "$1/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" \
        --token-file "$TOKEN_FILE" --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} \
        --manifest "corp1=$1/profiles/corp1.yaml" --manifest "corp2=$1/profiles/corp2.yaml" \
        --manifest "corpcred=$1/credentials/corpcred.yaml" --driver-config "corpcred=$1/credentials/corpcred.conf" \
        --auth "corpcred=$STAND_PA_CRED_AUTH"' _ "$STAND_DIR"
step_waits "deploy of the credentials generation accepted" 120 10 panel_call "201 202" deploy
step "row applied (health any: corpcred intentionally cannot connect)" wait_applied 300
step "the OTP profile is returned to awaiting-otp for the following scenarios" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
step_waits "the OTP profile awaits the code" 120 3 \
    bash -c 'nexec vpn-corp2 cat /run/g9s-vpn/state.json | command grep -q "\"state\": \"awaiting-otp\""'
precondition "the project is on the generation with the credentials profile (vpn-corpcred runs)" \
    bash -c '[ -n "$(ncid vpn-corpcred)" ] || { echo "switch the row to STAND_PA_TEMPLATE_ABCRED and deploy first (README, Path A stand)"; exit 1; }'
precondition "the row is applied (health any: vpn-corp2 waits for the code, vpn-corpcred cannot reach its endpoint)" wait_applied 300
precondition "the credentials value is loaded (the sidecar is not init-failed on a missing file)" \
    bash -c '! nexec vpn-corpcred cat /run/g9s-vpn/state.json | command grep -q "credentials-missing"'

step_matching "vpn-corpcred: the credentials file is there, root:root 0600" '^root:root 600$' \
    nexec vpn-corpcred stat -c '%U:%G %a' "/etc/g9s/files/$KEY"
step_fails_matching "vpn-corpcred: the file is read-only (an append is refused by the mount)" 'Read-only file system|Permission denied' \
    nexec vpn-corpcred sh -c "echo x >> /etc/g9s/files/$KEY"
step_matching "the router does not have the credentials file" '^absent$' \
    nexec router sh -c 'test ! -e "$1" && echo absent' sh "/etc/g9s/files/$KEY"
step_matching "vpn-corp2 (the other sidecar) does not have the credentials file" '^absent$' \
    nexec vpn-corp2 sh -c 'test ! -e "$1" && echo absent' sh "/etc/g9s/files/$KEY"
step_matching "devbox does not have the credentials file" '^absent$' \
    nexec devbox sh -c 'test ! -e "$1" && echo absent' sh "/etc/g9s/files/$KEY"
step_matching "the router has no credentials file of ANY profile (only manifests)" '^absent$' \
    nexec router sh -c 'test -d /etc/g9s/files || exit 1; if ls /etc/g9s/files/ | command grep -q "^vpn-cred-"; then exit 1; fi; echo absent'
evidence mounts-corpcred.txt ninspect vpn-corpcred '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
evidence mounts-router.txt ninspect router '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
evidence mounts-devbox.txt ninspect devbox '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
evidence files-corpcred.txt nexec vpn-corpcred ls -la /etc/g9s/files/
evidence files-router.txt nexec router ls -la /etc/g9s/files/
step_matching "docker inspect: the credentials mount of vpn-corpcred is read-only" "bind .* -> /etc/g9s/files/$KEY rw=false" \
    ninspect vpn-corpcred '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
step_not_matching "docker inspect: devbox mounts no panel file at all" '/etc/g9s/files/' ninspect devbox '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}'
