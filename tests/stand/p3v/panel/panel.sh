#!/bin/bash
# P3V stand — helper of the panel API for the Path A stand (test rigging).
#
# Drives ONE throwaway project of the panel through the API the operator's
# panel uses, so that the delivery of the stand is the panel's and nothing
# else (Amendment A-8 (3): acceptance of Path A on a stand project; the
# working installation is never touched). Generic by construction: no
# address, park name, node identifier or account lives here — they are
# parameters, and the repository holds the form of the calls only.
#
# Parameters (environment; tests/stand/p3v/env.stand.example names them):
#   PANEL_URL    base URL of the panel, https://<host>       (required)
#   CACERT       PEM root of trust of the panel               (required)
#   TOKEN_FILE   the admin token, one line                    (required)
#   RESOLVE      host:port:addr when the name is not in public DNS, else empty
#   NODE_ID      the node row the stand is assigned to        (required)
#   PROJECT      the stand project                             (required)
#   NAMESPACE    namespace of the project (create_project takes it as an argument)
#   PANEL_PYTHON python3 for the JSON bodies (default python3)
#
# The token is read from its file into a curl configuration file of mode 0600
# in a private work directory (0700, removed by panel_fini): it appears in no
# argument of any process. Response bodies stay in that directory too; the
# functions print codes and a few non-secret fields.
#
# Every API function prints the HTTP status code on its last line and leaves
# the response body in $WORK/resp.json. `panel_show` prints the fields of the
# last response (detail, code, version, warnings, deferred).
#
#   panel_init                        private work directory + curl configuration
#   panel_fini                        removes the work directory
#   panel_call EXPECTED FUNCTION..    runs a function, requires its code in EXPECTED
#                                     ("201 202"; "any" accepts every code)
#   create_project TEMPLATE NAMESPACE 201   (docker-compose, promote_mode manual)
#   patch_template TEMPLATE           200
#   assign                            201
#   configure BODY-FILE               200   (:configure with the file as the body)
#   configure_row ENVFILE [KEY=PATH[:visible|invisible]]...
#                                     builds the body: envs from KEY=VALUE lines,
#                                     files from paths (read blind, never printed)
#   config_names                     200   the stored keys of the row, "<group>:<name>" lines (names only)
#   row_prune TEMPLATE               200   deletes every stored key the TEMPLATE does not declare (a
#                                     template change that removes services: the panel refuses a configure
#                                     while persisted keys name services outside the template — the stand)
#   deploy                            201 | 202 | 409 recent_apply | 422 required_missing
#   get_config                        200   (:config of the row — names AND values of the
#                                     row; the scenarios print names only)
#   row                               the project row of the node with verdict and
#                                     containers (GET /admin/nodes/<id>?expand=containers)
#   row_field '<python expr over r>'  one field of the row JSON read on stdin
#   wait_applied [SECONDS]            until in-sync + applied (health any — RB-A2-03)
#   wait_applied_degraded [S] [SERVICES]  the same and the unhealthy services are exactly
#                                     SERVICES (default vpn-corp2: "applied, degraded
#                                     by waiting for the code")
#   wait_converged [SECONDS]          until verdict.reason == converged
#   restart_service SERVICE           200   ("Перезапустить сервис": {"workload": SERVICE})
#   recreate                          200   ("Пересоздать", no body)
#   reapply                           2xx   ("Сбросить" / apply again, no body)
#   remove_from_node                  200   ("Снять с узла")
#   delete_project                    204   (only when on no node; else 409 project_active)
#
# Direct use from a shell: PANEL_URL=... panel.sh <function> [args]
# (panel_init and panel_fini run around the call).

# shellcheck shell=bash

[ -n "${PANEL_URL:-}" ] && [ -n "${CACERT:-}" ] && [ -n "${TOKEN_FILE:-}" ] && [ -n "${NODE_ID:-}" ] && [ -n "${PROJECT:-}" ] \
    || { echo "panel.sh: PANEL_URL, CACERT, TOKEN_FILE, NODE_ID and PROJECT are required" >&2; exit 2; }
PANEL_PYTHON=${PANEL_PYTHON:-python3}
RESOLVE=${RESOLVE:-}
WORK=

panel_init() {
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/g9s-p3v-stand-panel.XXXXXX") || return 1
    chmod 700 "$WORK"
    {
        printf 'header = "Authorization: Bearer %s"\n' "$(tr -d '\r\n' <"$TOKEN_FILE")"
        printf 'header = "Content-Type: application/json"\n'
    } >"$WORK/curl.cfg"
    chmod 600 "$WORK/curl.cfg"
}

panel_fini() {
    [ -n "$WORK" ] && rm -rf "$WORK"
    WORK=
}

pct() {   # pct METHOD PATH [BODY-FILE]: the HTTP status code; the body in $WORK/resp.json
    local m=$1 p=$2 b=${3:-} extra=()
    [ -n "$RESOLVE" ] && extra=(--resolve "$RESOLVE")
    if [ -n "$b" ]; then
        curl -sS -K "$WORK/curl.cfg" --cacert "$CACERT" ${extra[@]+"${extra[@]}"} --connect-timeout 15 --max-time 240 \
            -X "$m" --data-binary @"$b" -o "$WORK/resp.json" -w '%{http_code}\n' "$PANEL_URL$p"
    else
        curl -sS -K "$WORK/curl.cfg" --cacert "$CACERT" ${extra[@]+"${extra[@]}"} --connect-timeout 15 --max-time 240 \
            -X "$m" -o "$WORK/resp.json" -w '%{http_code}\n' "$PANEL_URL$p"
    fi
}

panel_show() {   # the non-secret answer fields of the last response
    "$PANEL_PYTHON" - "$WORK/resp.json" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except ValueError as exc:
    print("body: not JSON (%s)" % exc)
    raise SystemExit(0)
if not isinstance(doc, dict):
    print("body: %s" % type(doc).__name__)
    raise SystemExit(0)
print(json.dumps({key: doc.get(key) for key in
                  ("detail", "code", "version", "warnings", "deferred", "compose_uncovered_services")}, sort_keys=True))
PY
}

panel_call() {   # panel_call EXPECTED FUNCTION [args...]: prints the code and the answer fields;
                #   EXPECTED is "201", "201 202" (any of the codes, separated by spaces) or "any"
    local expected=$1 fn=$2 out code; shift 2
    expected=${expected// /|}   # "201 202" -> "201|202": any of the listed codes (found on the stand: a set never matched)
    out=$("$fn" "$@") || true
    code=${out##*$'\n'}
    echo "panel: $fn -> $code"
    panel_show
    if [ "$expected" != any ] && ! command grep -Eq -- "^(($expected))\$" <<<"$code"; then
        echo "panel: expected $expected"
        return 1
    fi
    return 0
}

# ---- project and row -----------------------------------------------------------
node_get() { pct GET "/admin/nodes/$NODE_ID"; }

create_project() {   # create_project TEMPLATE NAMESPACE
    local template=$1 ns=${2:-${NAMESPACE:-default}}
    "$PANEL_PYTHON" - "$WORK/body.json" "$PROJECT" "$ns" "$template" <<'PY'
import json, sys
body = {"project_name": sys.argv[2], "namespaces": [sys.argv[3]], "project_type": "docker-compose",
        "promote_mode": "manual", "compose_template": open(sys.argv[4], encoding="utf-8").read()}
json.dump(body, open(sys.argv[1], "w", encoding="utf-8"))
PY
    pct POST "/admin/deployment-configs" "$WORK/body.json"
}

patch_template() {   # patch_template TEMPLATE
    "$PANEL_PYTHON" - "$WORK/body.json" "$1" <<'PY'
import json, sys
json.dump({"compose_template": open(sys.argv[2], encoding="utf-8").read()}, open(sys.argv[1], "w", encoding="utf-8"))
PY
    pct PATCH "/admin/deployment-configs/$PROJECT" "$WORK/body.json"
}

assign() {
    printf '{"project_name": "%s"}\n' "$PROJECT" >"$WORK/body.json"
    pct POST "/admin/nodes/$NODE_ID/projects" "$WORK/body.json"
}

configure() {   # configure BODY-FILE: the file is the body of :configure
    pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:configure" "$1"
}

configure_row() {   # configure_row ENVFILE [KEY=PATH[:visible|invisible]]...
    local envfile=$1; shift
    "$PANEL_PYTHON" - "$WORK/body.json" "$envfile" "$@" <<'PY'
import json, sys
body = {"envs": {}, "files": {}}
for line in open(sys.argv[2], encoding="utf-8"):
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    body["envs"][key.strip()] = {"value": value.strip().strip("'\"")}
for item in sys.argv[3:]:
    key, _, rest = item.partition("=")
    if rest.endswith(":visible") or rest.endswith(":invisible"):
        path, visibility = rest.rsplit(":", 1)
    else:
        path, visibility = rest, "invisible"
    body["files"][key] = {"value": open(path, encoding="utf-8").read(), "visibility": visibility}
json.dump(body, open(sys.argv[1], "w", encoding="utf-8"))
PY
    chmod 600 "$WORK/body.json"
    pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:configure" "$WORK/body.json"
}

config_names() {   # the stored keys of the row, one "<group>:<name>" a line (names only, never values)
    get_config >/dev/null || return 1
    "$PANEL_PYTHON" - "$WORK/resp.json" <<'P3V_PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except ValueError:
    raise SystemExit(0)
for group in ("envs", "files"):
    for name in sorted((doc.get(group) or {})):
        print("%s:%s" % (group, name))
P3V_PY
}

row_prune() {   # row_prune TEMPLATE: :configure that deletes every stored key the template does not declare
    local template=$1
    config_names >/dev/null || return 1
    "$PANEL_PYTHON" - "$WORK/body.json" "$WORK/resp.json" "$template" <<'P3V_PY'
import json, re, sys
stored = json.load(open(sys.argv[2]))
text = open(sys.argv[3], encoding="utf-8").read()
declared = set(re.findall(r"^    ([A-Z0-9_]+): [{]consumers:", text, re.MULTILINE))          # envs
files = set(re.findall(r"^    ([a-z0-9][a-z0-9.-]*): [{]consumers:", text, re.MULTILINE))    # file keys (dots: samba.yml)
delete = {"envs": sorted(name for name in (stored.get("envs") or {}) if name not in declared),
          "files": sorted(name for name in (stored.get("files") or {}) if name not in files)}
body = {"envs": {}, "files": {}, "delete": {group: names for group, names in delete.items() if names}}
json.dump(body, open(sys.argv[1], "w", encoding="utf-8"))
print("delete: " + json.dumps(body["delete"]))
P3V_PY
    chmod 600 "$WORK/body.json"
    configure "$WORK/body.json"
}

deploy() {
    printf '{}\n' >"$WORK/body.json"
    pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:deploy" "$WORK/body.json"
}

get_config() {   # the row's configuration (names AND values of the row — print names only)
    pct GET "/admin/nodes/$NODE_ID/projects/$PROJECT/config"
}

restart_service() {   # restart_service SERVICE ("Перезапустить сервис")
    printf '{"workload": "%s"}\n' "$1" >"$WORK/body.json"
    pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:restart" "$WORK/body.json"
}

recreate() { pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:recreate"; }
reapply() { pct POST "/admin/nodes/$NODE_ID/projects/$PROJECT:reapply"; }
remove_from_node() { pct DELETE "/admin/nodes/$NODE_ID/projects/$PROJECT"; }
delete_project() { pct DELETE "/admin/deployment-configs/$PROJECT"; }

row() {   # the project row of the node: [{verdict, apply_state, containers}]
    pct GET "/admin/nodes/$NODE_ID?expand=containers" >/dev/null || return 1
    "$PANEL_PYTHON" - "$WORK/resp.json" "$PROJECT" <<'PY'
import json, sys
def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)
doc = json.load(open(sys.argv[1]))
rows = [{"verdict": item.get("verdict"), "apply_state": item.get("apply_state"), "containers": item.get("containers")}
        for item in walk(doc) if item.get("project_name") == sys.argv[2]]
print(json.dumps(rows, sort_keys=True))
PY
}

row_field() {   # row_field '<python expression over r>': one field of the row JSON read on stdin
    "$PANEL_PYTHON" -c 'import json, sys
rows = json.load(sys.stdin)
if not rows:
    print("<no row>"); raise SystemExit(1)
value = eval(sys.argv[1], {"r": rows[0], "sorted": sorted})
print(json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else ("" if value is None else str(value).lower() if isinstance(value, bool) else value))' "$1"
}

row_unhealthy() {   # the services of the row whose container is not running+healthy (health null = no check)
    row | "$PANEL_PYTHON" -c 'import json, sys
rows = json.load(sys.stdin)
bad = sorted("%s:%s/%s" % (c.get("service"), c.get("state"), c.get("health")) for c in (rows[0].get("containers") or [])
             if c.get("state") != "running" or (c.get("health") not in (None, "healthy")))
print(" ".join(bad))'
}

_wait_row() {   # _wait_row <seconds> <python condition over r>: prints the row on every change
    local seconds=$1 condition=$2 deadline last="" cur
    deadline=$((SECONDS + seconds))
    while :; do
        cur=$(row) || cur='[{"verdict":{"sync":"none","health":"none","reason":"no-row"},"apply_state":{"status":"none"},"containers":[]}]'
        if [ "$cur" != "$last" ]; then echo "  t+$((SECONDS - deadline + seconds))s $cur"; last=$cur; fi
        if printf '%s' "$cur" | row_field "$condition" | command grep -qx true; then return 0; fi
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 3
    done
}

wait_applied() {   # wait_applied [SECONDS]: in-sync + applied, health any
    _wait_row "${1:-180}" "r['verdict']['sync'] == 'in-sync' and r['apply_state']['status'] == 'applied'"
}

# A row has settled when no container is inside the start period of its healthcheck ("starting").
# Found on the stand (2026-12-16): right after a recreate the verdict of the panel said
# "converged" while a fresh sidecar was still starting, and went "degraded" a minute later; a
# wait that returns on such a row proves nothing about the state it names.
ROW_SETTLED="all(c.get('health') != 'starting' for c in (r.get('containers') or []))"
ROW_BAD="sorted(c.get('service') for c in (r.get('containers') or []) if c.get('state') != 'running' or c.get('health') not in (None, 'healthy'))"

wait_applied_degraded() {   # wait_applied_degraded [SECONDS] [SERVICES]: + the services not running+healthy are exactly SERVICES
    local seconds=${1:-240} expected=${2:-vpn-corp2}
    _wait_row "$seconds" "($ROW_SETTLED and r['verdict']['sync'] == 'in-sync' and r['apply_state']['status'] == 'applied'
                          and $ROW_BAD == sorted('$expected'.split()))"
}

wait_converged() {   # wait_converged [SECONDS]: in-sync + applied + the verdict converged, every container settled and running+healthy
    _wait_row "${1:-240}" "(r['verdict']['sync'] == 'in-sync' and r['apply_state']['status'] == 'applied'
                          and r['verdict']['reason'] == 'converged' and $ROW_SETTLED and not $ROW_BAD)"
}

# ---- direct use ------------------------------------------------------------------
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    panel_init || exit 2
    trap panel_fini EXIT
    fn=${1:-}
    if [ -z "$fn" ] || ! declare -F "$fn" >/dev/null; then sed -n '2,62p' "$0" >&2; exit 2; fi
    shift
    "$fn" "$@"
fi
