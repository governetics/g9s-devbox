#!/bin/bash
# S-M20-P2 — The primary load is blind: the agent runs the loader with a
# marker value; the marker appears in no output of the loader, in no body
# the API answers, and in no file of this scenario's report; the answer
# carries `version` as a number; after the load the variables and the other
# file keys of the row are unchanged (names and counts, never values).
# Amendment A-6 (2), A-8 (4) to D-004; RB-A2-02; 63-path-a-delivery.md §5;
# 65-tests-and-stand-a2.md §1 (S-M20-P2). Delivery: panel (generation with
# the credentials profile corpcred).

cd "$(dirname "$0")/.." || exit 2
[ -f .env.stand ] || { echo "stand: copy tests/stand/p3v/env.stand.example to .env.stand and fill it" >&2; exit 2; }
. ./.env.stand
. ./scenarios/_lib.sh
[ "$STAND_DELIVERY" = panel ] || { echo "S-M20-P2 runs against the panel stand (STAND_DELIVERY=panel)" >&2; exit 2; }
. ./panel/panel.sh

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/g9s-p3v-p2m.XXXXXX") || exit 2
cleanup() { rm -rf "$TMPD"; panel_fini; }   # the marker file goes first
row_keys() {   # row_keys: names and counts of the env and file keys of the row (values never printed)
    get_config >/dev/null && python3 -c 'import json, sys
doc = json.load(open(sys.argv[1]))
def names(node):
    if isinstance(node, dict):
        return sorted(node)
    if isinstance(node, list):
        return sorted(str(item.get("name") or item.get("key")) for item in node if isinstance(item, dict))
    return ["<%s>" % type(node).__name__]
out = []
if isinstance(doc, dict):
    for key in ("envs", "files"):
        if key in doc:
            n = names(doc[key]); out.append("%s=%d:%s" % (key, len(n), " ".join(n)))
print("; ".join(out) or "shape: %s" % " ".join(sorted(doc) if isinstance(doc, dict) else type(doc).__name__))' "$WORK/resp.json"
}

panel_init
scenario_begin S-M20-P2 \
    "the primary load is blind: a marker value pushed by the loader appears nowhere — not in the loader's output, not in the API answers, not in this report; version is a number; the other keys of the row did not change" \
    "Amendment A-6 (2), A-8 (4) to D-004; RB-A2-02; 63-path-a-delivery.md section 5; 65-tests-and-stand-a2.md section 1 (S-M20-P2)"

precondition "the panel API answers for the node row" panel_call 200 node_get
precondition "the project is on the generation with the credentials profile (the key vpn-cred-corpcred-auth is declared)" \
    command grep -q 'vpn-cred-corpcred-auth:' "$STAND_PA_TEMPLATE_ABCRED"
KEYS_BEFORE=$(row_keys)
evidence row-keys-before.txt bash -c 'echo "$1"' _ "$KEYS_BEFORE"

# 1. the loader with a marker value (the marker is generated here and lives in one file outside the report)
MARKER=$(python3 -c 'import secrets; print("MK" + secrets.token_hex(10))')
printf 'stand-user\n%s\n' "$MARKER" >"$TMPD/corpcred.auth"
step_matching "the loader prints verdicts only (PUSHED <key>, version <n>): no length, no content" \
    '^PUSHED vpn-cred-corpcred-auth$' bash -c '
        python3 "$1/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" --token-file "$TOKEN_FILE" \
            --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} --auth "corpcred=$2" | tee "$3"' _ "$STAND_DIR" "$TMPD/corpcred.auth" "$STAND_EVIDENCE/$SCEN_NAME/loader-output.txt"
step_matching "the answer's version is a number" '^version [0-9]+$' cat "$STAND_EVIDENCE/$SCEN_NAME/loader-output.txt"
# 2–3. the independent scans: the loader's output, the API answer, the report
step_matching "the marker is in no line of the loader's output" '^marker-lines=0$' \
    bash -c 'm=$(sed -n "2p" "$1"); [ -n "$m" ] || exit 1; command grep -c -F -e "$m" "$2" | sed "s/^/marker-lines=/" || true' \
    _ "$TMPD/corpcred.auth" "$STAND_EVIDENCE/$SCEN_NAME/loader-output.txt"
step_matching "the marker is in no byte of the API's view of the row (GET :config; the body stays in the private work directory)" '^marker-lines=0$' \
    bash -c 'm=$(sed -n "2p" "$1"); [ -n "$m" ] || exit 1; get_config >/dev/null || exit 1; command grep -c -F -e "$m" "$WORK/resp.json" | sed "s/^/marker-lines=/" || true' \
    _ "$TMPD/corpcred.auth"
step "the marker is in no file of this scenario's report (journal and evidence)" \
    bash -c 'm=$(sed -n "2p" "$1"); [ -n "$m" ] || exit 1; hits=$(command grep -r -l -F -e "$m" "$2" "$3" 2>/dev/null); rc=$?; [ "$rc" -le 1 ] || exit "$rc"; [ "$rc" -eq 1 ] || { printf "%s\n" "$hits"; exit 1; }; echo "report clean"' \
    _ "$TMPD/corpcred.auth" "$STAND_EVIDENCE/$SCEN_NAME" "$SCEN_JOURNAL"
# 5. the other keys of the row did not change (names and counts)
KEYS_AFTER=$(row_keys)
evidence row-keys-after.txt bash -c 'echo "$1"' _ "$KEYS_AFTER"
step "the variables and the other file keys of the row are unchanged (names and counts)" bash -c '[ "$1" = "$2" ] && echo "unchanged: $1"' _ "$KEYS_BEFORE" "$KEYS_AFTER"
step_note "what the scans cover" "the loader's output, the API's :config answer and this report — the marker never entered the context of the agent either: it was generated by python3 into the file $TMPD, which the cleanup removes"
