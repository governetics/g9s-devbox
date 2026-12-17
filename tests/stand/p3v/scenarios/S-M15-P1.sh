#!/bin/bash
# S-M15-P1 — Path A: the state directory of route-init exists without
# host-prep — the container engine creates it (the one documented
# create_host_path: true). Before the first VPN deploy the directory is
# absent; after it: root:root, 0700 once the keeper started; the keeper
# writes and the barrier reads. After «Снять с узла» the directory stays in
# the host tree with the state files only. Step 4 "fresh tree" (two
# sub-cases, recorded): (a) a prepared tree without the identity marker, VPN
# variant directly; (b) a tree without services/ — the refusal text of the
# entrypoint and the directories the engine left behind, with the moment of
# their creation.
# Amendment A-6 (4) to D-004; D-002 A-3 (4); B-A2-19; design/62-route-init-
# keeper.md §7; 65-tests-and-stand-a2.md §1 (S-M15-P1). Delivery: panel.

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M15-P1 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

cleanup() {
    # The row is left on the VPN template pointing at the stand tree, with its keys.
    # The stand is left deployed on its own tree (VPN template, the code still to be entered).
    (patch_template "$STAND_PA_TEMPLATE" >/dev/null && row_restored >/dev/null && manifest_push corp1 corp2 >/dev/null \
        && deploy >/dev/null) 2>&1
    panel_fini
}

panel_init
scenario_begin S-M15-P1 \
    "the state directory of route-init is created by the engine without host-prep (the one create_host_path: true), becomes 0700 under the keeper, survives «Снять с узла»; fresh-tree sub-cases recorded" \
    "Amendment A-6 (4) to D-004; D-002 Amendment A-3 (4); B-A2-19; 62-route-init-keeper.md section 7; 65-tests-and-stand-a2.md section 1 (S-M15-P1)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the stand project exists on the panel (base deployment done)" panel_call 200 get_config
precondition "the stand tree carries the identity marker (first boot done by the base template)" node 'test -f "$HP/system/identity"'
precondition "the state directory does NOT exist before the first VPN deploy (a fresh stand tree: run this scenario first, or remove services/vpn of the stand tree after «Снять с узла»)" \
    node 'test ! -e "$HP/services/vpn/route-init" && echo absent'
precondition "the container engine created nothing under services/vpn yet" node 'ls -ld "$HP/services/vpn" 2>/dev/null || echo "no services/vpn"'

# 2. the first VPN deploy of the project: the engine creates the directory
step "the template of the project becomes with-vpn-panel (200)" panel_call 200 patch_template "$STAND_PA_TEMPLATE"
step "row configured (200)" panel_call 200 configure_row "$(row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
step "the manifests are loaded blind (exit 0)" manifest_push corp1 corp2
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: applied and degraded by waiting for the code" wait_applied_degraded 300 vpn-corp2
step_matching "the state directory exists, owned by the engine (root:root) and set to 0700 by the keeper" \
    '^root:root 700$' node 'stat -c "%U:%G %a" "$HP/services/vpn/route-init" </dev/null'
step_matching "the engine created the parents root:root 0755 (the documented exception)" \
    ' 755$' node 'stat -c "%U:%G %a" "$HP/services/vpn" </dev/null'
evidence state-dir-after-deploy.txt node 'ls -la "$HP/services/vpn/route-init" </dev/null'
step_matching "the keeper writes: readiness enabled of this netns" '"state": "enabled"' node 'cat "$HP/services/vpn/route-init/readiness.json" </dev/null'
step_matching "the barrier reads it through the root bind (route barrier: passed)" 'route barrier: passed' nlogs devbox
step_matching "the keeper is ok" '"ok": true' nexec route-init /usr/local/bin/route-init-entrypoint.sh status

# 3. «Снять с узла»: containers and networks go; the tree, the identity and the state directory stay
step "«Снять с узла» (200)" panel_call 200 remove_from_node
step_waits "containers and networks of the project are gone" 120 5 node '$D ps -a --filter "label=com.docker.compose.project=$P" -q | command grep -q . && exit 1; $D network ls --filter "label=com.docker.compose.project=$P" -q | command grep -q . && exit 1; echo gone'
step "the host tree, the identity and the state directory are still there (state files only)" \
    node 'test -f "$HP/system/identity" && test -d "$HP/services/vpn/route-init" && ls -A "$HP/services/vpn/route-init" | sort | tr "\n" " " | command grep -Eq "^original-default.json readiness.json $" && echo kept'
evidence state-dir-after-removal.txt node 'ls -la "$HP/services/vpn/route-init" </dev/null'
# 4. the repeated deploy: without the files it is refused BEFORE any container (RB-A2-02); after the load — the same state
step_matching "«Развернуть» without the files: 422 required_missing names the keys" 'required_missing|422' panel_call 422 deploy
evidence deploy-without-files.txt bash -c 'deploy; panel_show'
step "the project is assigned to the node again and the operator enters the values of the row (the form; 200)" panel_call 200 row_restored
step "the keys are loaded again by the operator's loader (exit 0)" manifest_push corp1 corp2
step_waits "deploy accepted" 120 10 panel_call "201 202" deploy
step "row: applied and degraded by waiting for the code (the directory was found on place)" wait_applied_degraded 300 vpn-corp2
step_matching "the state directory is still root:root 0700" '^root:root 700$' node 'stat -c "%U:%G %a" "$HP/services/vpn/route-init" </dev/null'
step_matching "the keeper rewrote the records of the previous namespace (fresh) and is ok" '"ok": true' nexec route-init /usr/local/bin/route-init-entrypoint.sh status

# 5. step "fresh tree" — two sub-cases on throwaway trees (STAND_PA_FRESH_TREE_A / _B), recorded.
# Measured on the stand (2026-12-16): the panel applies the whole project with one `compose up`; the
# file services bind directories an unprepared tree does not have, the engine refuses their containers,
# and the whole apply fails closed before devbox starts — nothing of P3V runs and the engine creates
# nothing. A fresh tree cannot be brought up through the panel at all, not even its first boot: the
# documented limit of Path A (runbook path-a-panel.md §10.4: the tree is prepared by someone with
# host access). Both sub-cases record exactly that.

agent_refused() {   # the row of the project: the agent deferred the application with compose_up_failed
    local cur
    cur=$(row) || return 1
    [ "$(printf '%s' "$cur" | row_field "r['apply_state']['status']")" = deferred ] &&
        [ "$(printf '%s' "$cur" | row_field "r['apply_state']['reason']")" = compose_up_failed ]
}
refusal_detail() {   # refusal_detail: every container of the project as the engine holds it, and where its mounts point
    node 'for s in devbox route-init router vpn-corp1 vpn-corp2 samba sftpgo; do
        c=$(cid $s); [ -n "$c" ] || continue
        printf "%s: " "$s"; $D inspect -f "{{.State.Status}} | error: {{.State.Error}} | started: {{.State.StartedAt}} | exit: {{.State.ExitCode}}" "$c" </dev/null
        $D inspect -f "{{range .Mounts}}  mount {{.Type}} {{.Source}} -> {{.Destination}}{{println}}{{end}}" "$c" </dev/null
    done'
}

if [ -n "${STAND_PA_FRESH_TREE_A:-}" ]; then
    step "(a) the row points at a prepared tree WITHOUT the identity marker; VPN variant directly" \
        panel_call 200 configure_row "$(STAND_PA_HOST_PATH=$STAND_PA_FRESH_TREE_A row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
    step "(a) the manifests are loaded again (the row was restored by the main flow: its files are gone)" manifest_push corp1 corp2
    step_waits "(a) deploy accepted" 120 10 panel_call "201 202" deploy
    step_waits "(a) the agent refused the application: compose_up_failed, the row deferred" 240 5 agent_refused
    step_matching "(a) devbox was never started (its container stays created)" '^created ' nstate devbox
    step "(a) the engine created nothing under the tree: no first boot, no state directory" \
        node "sudo -n test ! -e $STAND_PA_FRESH_TREE_A/services/vpn && sudo -n test ! -e $STAND_PA_FRESH_TREE_A/system/identity && echo nothing-created"
    evidence fresh-a-tree.txt node "sudo -n ls -la $STAND_PA_FRESH_TREE_A/services 2>&1; sudo -n stat -c '%a %U:%G %n %Y' $STAND_PA_FRESH_TREE_A/system/identity $STAND_PA_FRESH_TREE_A/services/vpn $STAND_PA_FRESH_TREE_A/services/vpn/route-init 2>&1 </dev/null || true"
    evidence fresh-a-row.txt row
    evidence fresh-a-containers.txt refusal_detail
    step_note "(a) observation" "a tree with the top roots but without the first boot fails the apply: devbox is never started, the row is deferred with compose_up_failed; which container the engine refused and why is read in fresh-a-containers.txt (the error the engine keeps) and fresh-a-row.txt; the design's expectation (the entrypoint's first-boot refusal, or the state directory appearing before it) is not reachable through the panel"
    step "(a) the throwaway tree is removed from the node (200)" panel_call 200 remove_from_node
else
    step_not_proven "(a) fresh tree without the identity marker, VPN variant directly" \
        "needs a second prepared tree of the stand: set STAND_PA_FRESH_TREE_A in env.stand (a host-prep tree whose first boot never ran)"
fi
if [ -n "${STAND_PA_FRESH_TREE_B:-}" ]; then
    step "(b) the project is assigned to the node again (the tree (a) was removed)" panel_call 201 assign
    step "(b) the row points at a tree WITHOUT services/ (no base preparation)" \
        panel_call 200 configure_row "$(STAND_PA_HOST_PATH=$STAND_PA_FRESH_TREE_B row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
    step "(b) the manifests are loaded again (the files of the row left it with «Снять с узла»)" manifest_push corp1 corp2
    step_waits "(b) deploy accepted" 120 10 panel_call "201 202" deploy
    step_waits "(b) the agent refused the application: compose_up_failed, the row deferred" 240 5 agent_refused
    step_matching "(b) devbox was never started (its container stays created)" '^created ' nstate devbox
    step "(b) the engine created nothing under the empty tree" \
        node "sudo -n test ! -e $STAND_PA_FRESH_TREE_B/services && sudo -n test ! -e $STAND_PA_FRESH_TREE_B/home && echo nothing-created"
    evidence fresh-b-tree.txt node "sudo -n ls -la $STAND_PA_FRESH_TREE_B 2>&1; sudo -n stat -c '%a %U:%G %n %Y' $STAND_PA_FRESH_TREE_B $STAND_PA_FRESH_TREE_B/home $STAND_PA_FRESH_TREE_B/services $STAND_PA_FRESH_TREE_B/services/vpn $STAND_PA_FRESH_TREE_B/services/vpn/route-init 2>&1 </dev/null || true"
    evidence fresh-b-row.txt row
    evidence fresh-b-containers.txt refusal_detail
    step_note "(b) observation" "an empty tree fails the apply before any container of devbox runs: the entrypoint's refusal (the text that names host-prep) belongs to the local delivery, where compose is run by hand service by service; through the panel the operator sees the row deferred with compose_up_failed; what the engine kept of the other services and where they point is read in fresh-b-containers.txt"
    step "(b) the throwaway tree is removed from the node (200)" panel_call 200 remove_from_node
else
    step_not_proven "(b) fresh tree without services/" \
        "needs an empty throwaway directory of the stand: set STAND_PA_FRESH_TREE_B in env.stand"
fi
