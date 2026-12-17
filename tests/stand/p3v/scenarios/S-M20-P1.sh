#!/bin/bash
# S-M20-P1 — A credentials file of the Path A stand (the generation
# {corp1, corp2, corpcred}: the profile with an unreachable endpoint) is
# visible to its own sidecar only, read-only: /etc/g9s/files/vpn-cred-corpcred-auth
# exists in vpn-corpcred and is absent in the router, in vpn-corp2 and in
# devbox; `docker inspect` mounts are the evidence.
# Measured on the stand (2026-12-17): the agent mounts the files directory
# of the service as a whole, read-only (`<project files>/vpn-corpcred ->
# /etc/g9s/files rw=false`), and inside the consumer every file shows as
# root:root 777 — not the mode the template declares. The declared mode is
# the mode of the file on the node's tree (`root:root 0600`; the `files`
# directory of the project `root:root 0700`), proven here by stat on the
# node. The mode the consumer sees is recorded (a note), not asserted: it is
# the agent's, and the documents must follow the measurement.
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
    "a credentials file is visible to its own sidecar only (present there, read-only; root:root 0600 on the node's tree; absent in the router, the other sidecar and devbox); the mounts prove it" \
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

step_matching "vpn-corpcred: the credentials file is there, owned by root" '^root:root [0-7]{3}$' \
    nexec vpn-corpcred stat -c '%U:%G %a' "/etc/g9s/files/$KEY"
step_note "the mode of the credentials file as the consumer sees it" \
    "$(nexec vpn-corpcred stat -c '%a' "/etc/g9s/files/$KEY" </dev/null | tr -d '\n') inside vpn-corpcred (the agent mounts the files directory of the service read-only as a whole; measured 777 on the stand, 2026-12-17 — not the mode the template declares)"
# The declared mode is the mode on the node's tree: the source of the files mount of the sidecar, read by stat
# through sudo (the `files` directory of the project is root only). The path is taken from the mount, never written.
FILES_MOUNT=$(ninspect vpn-corpcred '{{range .Mounts}}{{if eq .Destination "/etc/g9s/files"}}{{.Source}}{{end}}{{end}}' | tail -n 1)
step_matching "the node's tree: the credentials file is root:root 0600 (the mode the template declares)" '^root:root 600$' \
    node "sudo -n stat -L -c '%U:%G %a' '$FILES_MOUNT/$KEY'"
step_matching "the node's tree: the files directory of the project is root:root 0700 (reachable by root only)" '^root:root 700$' \
    node "sudo -n stat -c '%U:%G %a' '$(dirname "$FILES_MOUNT")'"
# The glob has to expand in the root shell: the directory is readable by root only, so the shell of the ssh
# user leaves the pattern as it is and stat looks for a file named `*` (the first run, 2026-12-17).
evidence files-on-node.txt node "sudo -n stat -c '%A %U:%G %n' '$(dirname "$FILES_MOUNT")' '$FILES_MOUNT'; sudo -n sh -c 'stat -L -c \"%A %U:%G %n\" \"\$1\"/*' sh '$FILES_MOUNT'"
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
step_matching "docker inspect: the files mount of vpn-corpcred is read-only (the directory of the service, as a whole)" \
    'bind \S+ -> /etc/g9s/files rw=false' \
    ninspect vpn-corpcred '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
step_note "the files mount of vpn-corpcred" "source directory: $(basename "$(dirname "$FILES_MOUNT")")/$(basename "$FILES_MOUNT") of the agent's project tree (the full path is in mounts-corpcred.txt); the files it carries: $(nexec vpn-corpcred ls /etc/g9s/files/ | tr '\n' ' ')"
step_not_matching "docker inspect: devbox mounts no panel file at all" '/etc/g9s/files/' ninspect devbox '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}'
