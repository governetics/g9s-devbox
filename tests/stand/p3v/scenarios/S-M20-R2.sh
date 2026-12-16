#!/bin/bash
# S-M20-R2 — Rotation of a credential by the panel (A-6 (10)): the
# generation {corp1, corp2, corpcred}; a new value of the credentials file
# through :configure (the loader) lands in the LIVE container; after
# «Перезапустить сервис» of the sidecar the materialized copy of the driver
# directory carries the hash of the new value right after the init (before
# connect_timeout). The connection with the new value is stage D (real-env).
# Amendment A-6 (10) to D-004; 63-path-a-delivery.md §7; B-A2-13;
# 65-tests-and-stand-a2.md §1 (S-M20-R2). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M20-R2 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/g9s-p3v-r2.XXXXXX") || exit 2
cleanup() { rm -rf "$TMPD"; panel_fini; }
push_auth() {   # push_auth <file>: the loader sends the auth slot of corpcred
    python3 "$STAND_DIR/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" \
        --token-file "$TOKEN_FILE" --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} --auth "corpcred=$1"
}
sha() { python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }

panel_init
scenario_begin S-M20-R2 \
    "rotation of a credential by the panel: the new value reaches the live container, the restarted sidecar materializes exactly it (hash) before the connect timeout" \
    "Amendment A-6 (10) to D-004; 63-path-a-delivery.md section 7; B-A2-13; 65-tests-and-stand-a2.md section 1 (S-M20-R2)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the project is on the generation with the credentials profile (vpn-corpcred runs)" bash -c '[ -n "$(ncid vpn-corpcred)" ]'
precondition "the row is applied (health any)" wait_applied 300

# 1. a new value (a fresh pair; the value never enters the report: hashes only)
python3 -c 'import secrets; print("stand-user"); print(secrets.token_hex(16))' >"$TMPD/auth.new"
NEW_HASH=$(sha "$TMPD/auth.new")
OLD_HASH=$(node "\$D exec \$(cid vpn-corpcred) sha256sum /etc/g9s/files/vpn-cred-corpcred-auth </dev/null" | cut -d' ' -f1)
step_note "before the rotation" "hash of the credentials file in the container: $OLD_HASH (the hash is not a secret)"

# 2–3. the new value through :configure; the live container gets it
step "the new value is sent by the loader (PUSHED, exit 0)" push_auth "$TMPD/auth.new"
step_waits "the live container shows the new value (the agent writes it without a restart)" 120 5 \
    bash -c '[ "$(node "\$D exec \$(cid vpn-corpcred) sha256sum /etc/g9s/files/vpn-cred-corpcred-auth </dev/null" | cut -d" " -f1)" = "$1" ] && echo "file updated in the live container"' _ "$NEW_HASH"
evidence row-after-configure.txt row

# 4–5. «Перезапустить сервис» of the sidecar; the materialized copy carries the new value right after the init
step "«Перезапустить сервис» vpn-corpcred (200)" panel_call 200 restart_service vpn-corpcred
step_waits "the materialized copy of the driver directory is the new value (before connect_timeout: 60 s)" 50 2 \
    bash -c 'h=$(node "\$D exec \$(cid vpn-corpcred) sha256sum /run/g9s-vpn/work/driver/auth </dev/null" 2>/dev/null | cut -d" " -f1); [ -n "$h" ] && [ "$h" = "$1" ] && echo "materialized auth hash: $h"' _ "$NEW_HASH"
evidence driver-dir.txt node "\$D exec \$(cid vpn-corpcred) ls -la /run/g9s-vpn/work/driver/ </dev/null"
step_matching "the materialized file is root:root 0600 (B-A2-13)" '^root:root 600$' nexec vpn-corpcred stat -c '%U:%G %a' /run/g9s-vpn/work/driver/auth
step_matching "the materialized driver directory is 0700" '^700$' nexec vpn-corpcred stat -c '%a' /run/g9s-vpn/work/driver
step_matching "the sidecar went through its init with the new value (no init-failed on credentials)" \
    '^not-init-failed$' bash -c 's=$(nexec vpn-corpcred cat /run/g9s-vpn/state.json) || exit 1; if printf "%s" "$s" | command grep -q "credentials-missing"; then echo init-failed; exit 1; fi; echo not-init-failed'
step_note "connection with the new value" "stage D (real-env corp2): the dummy/openvpn sidecar of the stand never connects to its unreachable endpoint"
