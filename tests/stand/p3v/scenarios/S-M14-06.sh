#!/bin/bash
# S-M14-06 — Emergency return through the panel when the keeper of the
# namespace fails for good: SSH to devbox is gone and the project row is not
# healthy — measured on the stand (2026-12-17): `failed / agent_deferred`,
# `apply_state deferred / start_watch_failed` (the start watch of the agent
# sees the crash loop of the owner at the barrier), not `degraded`. Switching
# the row to the base template (no VPN) and "Развернуть" bring SSH back
# without any shell on the node; the cause is fixed; the return to the VPN
# template reaches "applied + degraded by the code", the code, converged.
# What the panel did with the VPN key values of the row is recorded (not
# assumed).
# RB-A2-04 (design/66-review-deltas-a2.md); 63-path-a-delivery.md §8a;
# design/65-tests-and-stand-a2.md §1 (S-M14-06). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M14-06 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

key_names() {   # key_names: the NAMES of the env and file keys of the row (values never printed)
    get_config >/dev/null && python3 -c 'import json, sys
doc = json.load(open(sys.argv[1]))
def names(node):
    if isinstance(node, dict):
        return sorted(node)
    if isinstance(node, list):
        return sorted(str(item.get("name") or item.get("key")) for item in node if isinstance(item, dict))
    return ["<%s>" % type(node).__name__]
if isinstance(doc, dict):
    print("top: %s" % " ".join(sorted(doc)))
    for key in ("envs", "files"):
        if key in doc:
            print("%s: %s" % (key, " ".join(names(doc[key]))))
else:
    print("top: <%s>" % type(doc).__name__)' "$WORK/resp.json"
}

cleanup() {
    # A successful state is already restored; only a failed or unproven run needs best-effort recovery — in
    # the order of the runbook: the base template first (compose removes the keeper), THEN the records are
    # removed, then the VPN template returns. Found on the stand (2026-12-17): the records removed under a
    # running keeper make it take the routed default for the original one and refuse for good
    # (`transit-unreachable`, a restart loop) — the next start of devbox would die at the barrier.
    local restore_rc=0
    if [ "$SCEN_FAILED" -gt 0 ] || [ "$SCEN_NOTPROVEN" -gt 0 ]; then
        ( panel_call 200 patch_template "$STAND_PA_BASE_TEMPLATE" \
            && panel_call 200 row_prune "$STAND_PA_BASE_TEMPLATE" \
            && panel_call "201 202" deploy ) >/dev/null 2>&1 || restore_rc=1
        node '$D ps -aq --filter "label=com.docker.compose.project=$P" --filter "label=com.docker.compose.service=route-init" -q | command grep -q . && exit 1
              sudo -n rm -f "$HP/services/vpn/route-init/readiness.json" "$HP/services/vpn/route-init/original-default.json" && echo removed' \
            >/dev/null 2>&1 || restore_rc=1
        ( panel_call 200 patch_template "$STAND_PA_TEMPLATE" \
            && panel_call 200 row_prune "$STAND_PA_TEMPLATE" \
            && panel_call 200 configure_row "$(row_env_file)" \
                "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE" \
            && manifest_push corp1 corp2 \
            && panel_call "201 202" deploy ) >/dev/null 2>&1 || restore_rc=1
    fi
    panel_fini
    return "$restore_rc"
}

panel_init
scenario_begin S-M14-06 \
    "emergency return through the panel: a persistent keeper failure takes SSH away and the row is not healthy (failed / agent_deferred by the start watch); the base template and Deploy bring SSH back without a shell on the node; after the fix the VPN template is back" \
    "RB-A2-04 (66-review-deltas-a2.md); 63-path-a-delivery.md section 8a; 65-tests-and-stand-a2.md section 1 (S-M14-06)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the OTP sidecar is returned to awaiting-otp after S-M20-R1" \
    node '$D restart "$(cid vpn-corp2)" >/dev/null && echo restarted'
precondition "the project is on the credentials VPN template, applied; corp2 and corpcred are unhealthy" \
    wait_applied_degraded 300 "vpn-corp2 vpn-corpcred"
precondition "SSH to the stand devbox works before the failure" dev_run 'echo ssh-ok'
evidence row-keys-vpn-template.txt key_names

# 1–2. a persistent failure of the keeper: the state directory holds an unreadable record
step "the state directory is corrupted (failure injection: an invalid readiness record)" \
    node 'sudo -n sh -c "printf \"garbage\\n\" > $HP/services/vpn/route-init/readiness.json" && echo corrupted'
step "«Перезапустить сервис» devbox: the barrier reads the bad record and dies before sshd (200)" panel_call 200 restart_service devbox
step_waits "SSH to devbox is gone (the barrier keeps devbox from sshd)" 240 10 bash -c '! dev_run "echo ssh-ok" 2>/dev/null'
# The panel answers the restart at once and its row lags a few seconds (measured on the stand, 2026-12-17: the
# snapshot right after the answer still showed the owner healthy inside an "applying" epoch). The wait is for the
# settled row; what it then says about a crash-looping owner is recorded: degraded, or failed by the start watch.
step_waits "row: settled and not healthy — devbox is not running healthy" 300 5 \
    bash -c 'row | row_field "($ROW_SETTLED and r[\"verdict\"][\"health\"] in (\"degraded\", \"failed\") and \"devbox\" in $ROW_BAD)" | command grep -qx true'
evidence row-keeper-failure.txt row
step_note "what the row says about the failure of the owner" \
    "$(row | row_field "r['verdict']['health'] + ' / ' + r['verdict']['reason'] + ' / ' + r['apply_state']['status'] + (': ' + r['apply_state']['reason'] if r['apply_state'].get('reason') else '')" 2>/dev/null)"
evidence devbox-journal-keeper-failure.txt nlogs devbox 80
evidence route-init-journal-keeper-failure.txt nlogs route-init 80

# 3. the emergency return: the base template by the panel, "Развернуть", SSH is back
step "the row is switched to the base template (no VPN) by the panel (200)" panel_call 200 patch_template "$STAND_PA_BASE_TEMPLATE"
step "keys outside the base template are pruned (200)" \
    panel_call 200 row_prune "$STAND_PA_BASE_TEMPLATE"
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: converged on the base template" wait_converged 300
step_waits "SSH to devbox is restored" 180 5 dev_run 'echo ssh-ok'
step_matching "router, route-init and the sidecars are gone (compose removed the services of the VPN template)" \
    '^(devbox ?|sftpgo ?|samba ?)+$' node 'svcs | cut -d" " -f1 | sort | tr "\n" " "; echo'
evidence containers-base-template.txt node svcs
evidence row-keys-base-template.txt key_names
step_note "what the panel did with the VPN key values" \
    "compare row-keys-vpn-template.txt and row-keys-base-template.txt (names only): keys not declared by the base template are either dropped or kept as operator keys — recorded, then checked by the return below"

# 5. the cause is fixed (the stale record is removed — the keeper writes a fresh one), the VPN template returns
step "the cause is fixed: the unreadable state records are removed (the keeper starts fresh)" \
    node 'sudo -n rm -f "$HP/services/vpn/route-init/readiness.json" "$HP/services/vpn/route-init/original-default.json" && echo removed'
step "the row is switched back to the VPN template (200)" panel_call 200 patch_template "$STAND_PA_TEMPLATE"
step "keys outside the two-profile VPN template are pruned (200)" \
    panel_call 200 row_prune "$STAND_PA_TEMPLATE"
step "the keys are loaded again if the base template dropped them (the loader is idempotent: UNCHANGED values are fine)" manifest_push corp1 corp2
step "row configured again (the VPN variables; idempotent)" panel_call 200 configure_row "$(row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
step "SSH to devbox works on the VPN template" dev_run 'echo ssh-ok'
step_matching "the keeper is ok in the new namespace" '"ok": true' nexec route-init /usr/local/bin/route-init-entrypoint.sh status
step "g9s-vpn connect corp2 from the real SSH terminal: CONNECTED" \
    bash -c 'otp_connect corp2 200 >"$1"; cat "$1"; verdict_in "$1" CONNECTED' _ "$STAND_EVIDENCE/$SCEN_NAME/otp-connect.txt"
step "row: converged after the code" wait_converged 240
