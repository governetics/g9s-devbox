# P3V stand — shared functions of the scenario scripts. Test rigging, not a
# deployment variant. Every tests/stand/p3v/scenarios/S-M-*.sh sources the
# stand's env file (.env.stand) first and then this file.
#
# Form of a scenario (design 65-tests-and-stand-a2.md section 3): header,
# preconditions (a failing one is PRECONDITION and RESULT NOT PROVEN), steps
# with an expectation — STEP ok|FAIL <n> <what>, the output of every step is
# an evidence file — NOT PROVEN for a step that needs a sanction or a real
# VPN, cleanup in a trap, one final line RESULT PASS|FAIL|NOT PROVEN <name>.
# Exit codes as the P3V suite: 0 PASS, 1 FAIL, 3 NOT PROVEN.
#
# Where commands run: `node '<script>'` runs a shell script in the host shell
# of the node — locally, or through the one ssh command of STAND_SSH. Inside
# it: D is the docker command line, P the stand project, R the clone on the
# node, HP the host tree, `cid <service>` the container id. A node script is
# fed to `bash -s` on stdin: a command inside it that would read stdin
# (`docker exec -i`, ssh) gets `</dev/null` unless the script means it.
# Nothing here prints a secret: the panel token never leaves its file (the
# curl config of panel.sh), file values are read by the helper blind.

# shellcheck shell=bash

[ -n "${STAND_PROJECT:-}" ] || { echo "stand: source tests/stand/p3v/.env.stand before scenarios/_lib.sh" >&2; exit 2; }
STAND_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCENARIOS="$STAND_DIR/scenarios"
STAND_EVIDENCE=${STAND_EVIDENCE:-/tmp/g9s-p3v-stand-evidence}
STAND_DELIVERY=${STAND_DELIVERY:-local}
STAND_OTP_CODE=${STAND_OTP_CODE:-123456}
DOCKER=${DOCKER:-sudo -n docker}
STAND_REPO_ON_NODE=${STAND_REPO_ON_NODE:-$PWD}
STAND_HOST_PATH=$DEVBOX_HOST_PATH
[ "$STAND_DELIVERY" = panel ] && STAND_HOST_PATH=$STAND_PA_HOST_PATH
SCEN_JOURNAL=

say() {   # one line of the scenario journal, on stdout and in the journal file
    printf '%s\n' "$*"
    [ -n "$SCEN_JOURNAL" ] && printf '%s\n' "$*" >>"$SCEN_JOURNAL"
    return 0
}

slug() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '-' | cut -c1-60; }

_export_all() {   # before a command of a step runs: a `bash -c '<script>'` child gets every function and variable
    local name      # of the scenario (a child shell inherits neither by itself; found on the stand: the first
    for name in $(declare -F | awk '{print $3}'); do export -f "$name"; done   # precondition, exit 127)
    for name in $(compgen -v); do export "$name" 2>/dev/null || true; done
}

scenario_begin() {   # scenario_begin <NAME> "<what it proves>" "<Amendment / delta>"
    SCEN_NAME=$1
    mkdir -p "$STAND_EVIDENCE/$SCEN_NAME" || exit 2
    SCEN_JOURNAL="$STAND_EVIDENCE/$SCEN_NAME.journal"
    : >"$SCEN_JOURNAL"
    SCEN_STEPS=0 SCEN_FAILED=0 SCEN_NOTPROVEN=0
    SCEN_T0=$SECONDS
    trap scenario_finish EXIT
    say "scenario: $SCEN_NAME"
    say "proves: $2"
    say "reference: $3"
    say "delivery: $STAND_DELIVERY; project: $STAND_PROJECT; started (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    say "source: $(git -C "$STAND_DIR" rev-parse --short HEAD 2>/dev/null || echo '?') ($STAND_DIR)"
}

scenario_finish() {   # the EXIT trap: cleanup, then the one RESULT line
    local rc=$? verdict=PASS
    trap - EXIT
    if declare -F cleanup >/dev/null; then cleanup || say "cleanup: returned $?"; fi
    if [ "$SCEN_FAILED" -gt 0 ]; then verdict=FAIL; rc=1
    elif [ "$SCEN_NOTPROVEN" -gt 0 ]; then verdict="NOT PROVEN"; rc=3
    else rc=0; fi
    say "steps: $SCEN_STEPS failed: $SCEN_FAILED not proven: $SCEN_NOTPROVEN; elapsed: $((SECONDS - SCEN_T0)) s"
    say "RESULT $verdict $SCEN_NAME"
    exit "$rc"
}

precondition() {   # precondition "<what>" <command...>: a failing one stops the scenario as NOT PROVEN
    local what=$1 file rc; shift
    file="$STAND_EVIDENCE/$SCEN_NAME/00-precondition-$(slug "$what").txt"
    { echo "# precondition: $what"; echo "# $*"; _export_all; "$@"; rc=$?; echo "[exit $rc]"; } >"$file" 2>&1
    if [ "$rc" -eq 0 ]; then say "PRECONDITION ok: $what"
    else
        say "PRECONDITION FAILED: $what — $(tail -n 1 "$file"); see $file"
        SCEN_NOTPROVEN=$((SCEN_NOTPROVEN + 1))
        exit 3
    fi
}

step_file() { printf '%s/%s/%02d-%s.txt' "$STAND_EVIDENCE" "$SCEN_NAME" "$SCEN_STEPS" "$(slug "$1")"; }

_assemble() {   # _assemble <evidence file> <rc> <body> <command...>
    local file=$1 rc=$2 body=$3; shift 3
    { echo "# step $SCEN_STEPS: $SCEN_WHAT"; echo "# $*"; cat "$body"; echo "[exit $rc]"; } >"$file"
}

_judge() {   # _judge <ok|FAIL> <what> <file>
    if [ "$1" = ok ]; then say "STEP ok $SCEN_STEPS: $2"
    else say "STEP FAIL $SCEN_STEPS: $2 — $(grep -v '^# ' "$3" | tail -n 2 | tr '\n' ' ')"; SCEN_FAILED=$((SCEN_FAILED + 1)); fi
}

step() {   # step "<what>" <command...>: ok when the command exits 0
    local what=$1 file body rc; shift
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_WHAT=$what
    file=$(step_file "$what"); body=$file.body
    _export_all; "$@" >"$body" 2>&1; rc=$?
    _assemble "$file" "$rc" "$body" "$@"; rm -f "$body"
    [ "$rc" -eq 0 ] && _judge ok "$what" "$file" || _judge FAIL "$what" "$file"
    return 0
}

step_matching() {   # step_matching "<what>" <ERE> <command...>: exit 0 AND the output matches
    local what=$1 ere=$2 file body rc; shift 2
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_WHAT=$what
    file=$(step_file "$what"); body=$file.body
    _export_all; "$@" >"$body" 2>&1; rc=$?
    if [ "$rc" -eq 0 ] && command grep -Eq -- "$ere" "$body"; then _assemble "$file" "$rc" "$body" "$@"; _judge ok "$what" "$file"
    else _assemble "$file" "$rc" "$body" "$@"; _judge FAIL "$what" "$file"; fi
    rm -f "$body"
    return 0
}

step_not_matching() {   # step_not_matching "<what>" <ERE> <command...>: exit 0 AND no match
    local what=$1 ere=$2 file body rc; shift 2
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_WHAT=$what
    file=$(step_file "$what"); body=$file.body
    _export_all; "$@" >"$body" 2>&1; rc=$?
    if [ "$rc" -eq 0 ] && ! command grep -Eq -- "$ere" "$body"; then _assemble "$file" "$rc" "$body" "$@"; _judge ok "$what" "$file"
    else _assemble "$file" "$rc" "$body" "$@"; _judge FAIL "$what" "$file"; fi
    rm -f "$body"
    return 0
}

step_fails() {   # step_fails "<what>" <command...>: the command is expected to exit non-zero
    local what=$1 file body rc; shift
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_WHAT=$what
    file=$(step_file "$what"); body=$file.body
    _export_all; "$@" >"$body" 2>&1; rc=$?
    _assemble "$file" "$rc" "$body" "$@"; rm -f "$body"
    [ "$rc" -ne 0 ] && _judge ok "$what" "$file" || _judge FAIL "$what" "$file"
    return 0
}

step_fails_matching() {   # step_fails_matching "<what>" <ERE> <command...>: non-zero exit AND a match
    local what=$1 ere=$2 file body rc; shift 2
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_WHAT=$what
    file=$(step_file "$what"); body=$file.body
    _export_all; "$@" >"$body" 2>&1; rc=$?
    if [ "$rc" -ne 0 ] && command grep -Eq -- "$ere" "$body"; then _assemble "$file" "$rc" "$body" "$@"; _judge ok "$what" "$file"
    else _assemble "$file" "$rc" "$body" "$@"; _judge FAIL "$what" "$file"; fi
    rm -f "$body"
    return 0
}

wait_for() {   # wait_for <seconds> <interval> <command...>: 0 when the command succeeds before the deadline
    local seconds=$1 interval=$2 deadline tries=0; shift 2
    deadline=$((SECONDS + seconds))
    while :; do
        tries=$((tries + 1))
        _export_all; "$@" && { echo "reached after $((SECONDS - deadline + seconds)) s ($tries tries)"; return 0; }
        [ "$SECONDS" -ge "$deadline" ] && { echo "not reached within $seconds s ($tries tries)"; return 1; }
        sleep "$interval"
    done
}

step_waits() {   # step_waits "<what>" <seconds> [interval] <command...>: polled every <interval> s (default 3)
    local what=$1 seconds=$2 interval=3; shift 2
    # A number right after the seconds is the interval (the scenarios pass one); found on the stand:
    # without this the interval was taken for the command.
    case ${1:-} in ''|*[!0-9]*) ;; *) interval=$1; shift ;; esac
    step "$what" wait_for "$seconds" "$interval" "$@"
}

step_not_proven() {   # step_not_proven "<what>" "<reason: what it needs (a sanction, a real VPN)>"
    SCEN_STEPS=$((SCEN_STEPS + 1)); SCEN_NOTPROVEN=$((SCEN_NOTPROVEN + 1))
    say "STEP NOT PROVEN $SCEN_STEPS: $1 — $2"
}

step_note() { say "NOTE $1: $2"; }

evidence() {   # evidence <name> <command...>: the output of the command is kept as <name>; a failing command is a FAIL
    local name=$1 file rc; shift
    file="$STAND_EVIDENCE/$SCEN_NAME/$name"
    _export_all; "$@" >"$file" 2>&1; rc=$?
    if [ "$rc" -eq 0 ]; then say "evidence: $SCEN_NAME/$name"
    else say "evidence: $SCEN_NAME/$name (the command exited $rc — counted as a failed step)"; SCEN_FAILED=$((SCEN_FAILED + 1)); fi
    return 0
}

verdict_in() {   # verdict_in <file> <VERDICT> [ERE of the reason]: the last line of the file that starts with a verdict word
    # Found on the stand (2026-12-16): over SSH the terminal carries a transport line after the client is
    # gone ("Connection to … closed."), and the client prints its hint after NOT_READY — the verdict is
    # the last line that starts with one of the verdict words, not the last line of the file.
    local line
    line=$(tr -d '\r' < "$1" | command grep -E '^[[:space:]]*(CONNECTED|NOT_READY|NOT_RUNNING|OTP_IN_LOGS|ERROR)([[:space:]]|$)' | tail -n 1) || return 1
    if [ -n "${3:-}" ]; then command grep -Eq -- "(^|[^A-Za-z_])$2 $3\$" <<<"$line"
    else command grep -Eq -- "(^|[^A-Za-z_])$2( .*)?\$" <<<"$line"; fi
}

j() {   # j '<python expression over d>': reads JSON on stdin (python3 of the standard library)
    python3 -c 'import json, sys
d = json.load(sys.stdin)
v = eval(sys.argv[1], {"d": d, "len": len, "sorted": sorted, "any": any, "all": all, "str": str, "int": int})
print(json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else ("" if v is None else str(v).lower() if isinstance(v, bool) else v))' "$1"
}

# ---- the node -----------------------------------------------------------------
NODE_PRELUDE='D=${DOCKER:-sudo -n docker}; P=$STAND_PROJECT; R=$STAND_REPO_ON_NODE; HP=$STAND_HOST_PATH
cid() { $D ps -a -q --filter "label=com.docker.compose.project=$P" --filter "label=com.docker.compose.service=$1" | head -1; }
svcs() { $D ps -a --filter "label=com.docker.compose.project=$P" --format "{{.Label \"com.docker.compose.service\"}} {{.ID}} {{.State}} {{.Status}}"; }
# Reads under the host tree of the stand (root-only directories): the plain call is tried first and,
# when it does not succeed and names the tree, it is repeated through passwordless sudo (found on the
# stand: a plain test -f under the root-only tree is refused for the ssh user).
_hp() {   # every tree of the stand lives under the same prefix; a read the ssh user cannot make is repeated through sudo
    local bin=$1; shift
    command "$bin" "$@" 2>/dev/null && return 0
    case "$*" in *"$HP"*|*/var/lib/g9s-devbox-stand*) sudo -n "$bin" "$@" ;; *) command "$bin" "$@" ;; esac
}
test() { builtin test "$@" && return 0; case "$*" in *"$HP"*) sudo -n /usr/bin/test "$@" ;; *) return 1 ;; esac; }
ls() { _hp ls "$@"; }
stat() { _hp stat "$@"; }
cat() { _hp cat "$@"; }
'

node() {   # node '<script>': runs the script in a shell of the node (locally or through STAND_SSH)
    local script
    script=$(printf 'STAND_PROJECT=%q STAND_REPO_ON_NODE=%q STAND_HOST_PATH=%q DOCKER=%q\n%s\n%s\n' \
        "$STAND_PROJECT" "$STAND_REPO_ON_NODE" "$STAND_HOST_PATH" "$DOCKER" "$NODE_PRELUDE" "$1")
    if [ -n "${STAND_SSH:-}" ]; then
        # shellcheck disable=SC2086
        $STAND_SSH 'bash -s' <<<"$script"
    else
        bash -s <<<"$script"
    fi
}

compose() {   # compose <compose arguments...>: the compose project of the LOCAL stand
    local args compose_file=${STAND_COMPOSE_VPN:?"compose: set STAND_COMPOSE_VPN to the generated compose.vpn.yml of the local stand"}
    args=$(printf '%q ' "$@")
    node "cd \"\$R\" && \$D compose -p \"\$P\" --env-file \"\$R/tests/stand/p3v/.env.stand\" -f $(printf '%q' "$compose_file") -f tests/stand/p3v/compose.stand.yml $args"
}

ncid() {   # ncid <service>: the short id of the service container on the node ("" when there is none).
    # The stand (2026-12-16): five scenarios called this helper and the library did not define it.
    node "cid $1" </dev/null | tail -n 1
}

ninspect() {   # ninspect <service> <format>: docker inspect of the service container
    node "c=\$(cid $1); [ -n \"\$c\" ] || { echo \"no container of the stand project runs as $1\" >&2; exit 1; }; \$D inspect -f '$2' \"\$c\" </dev/null"
}

ncid_full() {   # ncid_full <service>: the full id of the service container on the node
    ninspect "$1" '{{.Id}}' | tail -n 1
}

nstate() {   # nstate <service>: "<state> <health|-> <RestartCount>"
    ninspect "$1" '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}} {{.RestartCount}}'
}

nexec() {   # nexec <service> [--user U] <command...>: docker exec without a terminal
    local svc=$1 opts=() args; shift
    if [ "$1" = --user ]; then opts=(--user "$2"); shift 2; fi
    args=$(printf '%q ' "$@")
    node "\$D exec ${opts[@]+$(printf '%q ' "${opts[@]}")} \$(cid $svc) $args </dev/null"
}

nlogs() {   # nlogs <service> [lines]: the journal of the service container (stdout and stderr)
    node "\$D logs --tail ${2:-400} \$(cid $1) 2>&1 </dev/null"
}

dummy_ctl() {   # dummy_ctl <service> <g9s-dummy-ctl arguments...>: stand only (from the host shell of the node)
    local svc=$1; shift
    nexec "$svc" g9s-dummy-ctl "$@"
}

# ---- the panel stand (after panel/panel.sh is sourced) --------------------------
# The variables of the row come from .env.stand through STAND_PA_*; only the
# keys the template declares are sent (the template names them in its
# x-g9s-config.envs). The file is written into the private work directory of
# the helper and printed by its path only.

row_env_file() {   # row_env_file [TEMPLATE]: prints the path of the row's KEY=VALUE file
    local template=${1:-$STAND_PA_TEMPLATE} out="$WORK/row.env" key value
    : >"$out" && chmod 600 "$out" || return 1
    while read -r key; do
        case $key in
            DEVBOX_HOST_PATH) value=$STAND_PA_HOST_PATH ;;
            DEVBOX_IMAGE) value=$STAND_PA_DEVBOX_IMAGE ;;
            VPN_ROUTER_IMAGE) value=$STAND_PA_ROUTER_IMAGE ;;
            VPN_ROUTE_INIT_IMAGE) value=$STAND_PA_ROUTE_INIT_IMAGE ;;
            DEVBOX_SSH_BIND) value=$STAND_PA_SSH_BIND ;;
            DEVBOX_SSH_PORT) value=$STAND_PA_SSH_PORT ;;
            DEVBOX_SMB_BIND) value=$STAND_PA_SMB_BIND ;;
            DEVBOX_WEBDAV_BIND) value=$STAND_PA_WEBDAV_BIND ;;
            DEVBOX_WEBDAV_PORT) value=$STAND_PA_WEBDAV_PORT ;;
            VPN_CORP*_IMAGE) value=$(eval "printf '%s' \"\${STAND_PA_${key#VPN_}_OVERRIDE:-\${STAND_PA_${key#VPN_}:-}}\"") ;;
            *) eval "value=\${$key:-}" ;;
        esac
        if [ -n "$value" ]; then printf '%s=%s\n' "$key" "$value" >>"$out"
        else echo "row: no stand value for the optional key $key (not sent)" >&2; fi
    done < <(command grep -Eo '^    [A-Z0-9_]+: \{consumers:' "$template" | sed -E 's/^    ([A-Z0-9_]+):.*/\1/')
    echo "$out"
}

row_restored() {   # after «Снять с узла» the node has no row at all (404; measured on the stand): the project is
    local code      # assigned to the node again, then the operator enters the values of the row (the form)
    code=$(assign) || return 1
    case $code in 201|409) ;; *) echo "$code"; return 1 ;; esac   # 409: the row already exists on the node
    configure_row "$(row_env_file)" "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
}

manifest_push() {   # manifest_push <id>...: the loader pushes the stand manifests blind (exit 0 = PUSHED)
    local args=() id path
    for id in "$@"; do
        # The profiles of the set live in profiles/; profile C of the growth scenario — in extra/ (the README:
        # kept outside profiles/ on purpose). Found on the stand (2026-12-17): profiles/corp3.yaml does not exist.
        path="$STAND_DIR/profiles/$id.yaml"
        [ -f "$path" ] || path="$STAND_DIR/extra/$id.yaml"
        args+=(--manifest "$id=$path")
    done
    # shellcheck disable=SC2086
    python3 "$STAND_DIR/../../../deploy/vpn/panel-push.py" push --panel-url "$PANEL_URL" --cacert "$CACERT" \
        --token-file "$TOKEN_FILE" --node "$NODE_ID" --project "$PROJECT" ${PANEL_RESOLVE:+--resolve "$PANEL_RESOLVE"} "${args[@]}"
}

# ---- the terminal of the dev user (where g9s-vpn runs) -----------------------
# Local delivery: `docker exec` into the stand devbox from the host shell (no
# endpoint is published). Panel stand: the real SSH terminal of the stand
# devbox by its published endpoint — the delivery of the product.

dev_ssh() {   # dev_ssh <ssh arguments...>: the SSH terminal of the stand devbox (its published endpoint, the stand key)
    ssh -o BatchMode=yes -o ConnectTimeout=10 -i "$STAND_DEV_SSH_KEY" -p "$STAND_DEV_SSH_PORT" \
        "$STAND_DEV_SSH_USER@$STAND_DEV_SSH_HOST" "$@"
}

dev_run() {   # dev_run '<command>': a command of the dev user, without a terminal
    if [ "$STAND_DELIVERY" = panel ]; then
        dev_ssh "$1" </dev/null
    else
        nexec devbox --user dev bash -c "$1"
    fi
}

STAND_DEV_SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -i "$STAND_DEV_SSH_KEY" -p "$STAND_DEV_SSH_PORT"
    "$STAND_DEV_SSH_USER@$STAND_DEV_SSH_HOST")

CTL_PY='import json, sys, urllib.error, urllib.request
conf = dict(line.rstrip("\n").split("=", 1) for line in open("/etc/g9s-devbox/vpn.conf") if "=" in line)
url = "http://%s:%s/g9s/vpn/v1%s" % (conf["G9S_VPN_ROUTER_IP"], conf["G9S_VPN_CTL_PORT"], sys.argv[1])
try:
    sys.stdout.write(urllib.request.urlopen(url, timeout=8).read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    sys.stdout.write(exc.read().decode("utf-8")); sys.exit(1)'

# The status of the control point is the exit code of the probe (a refusal is non-zero): the output is
# captured first and the carriage returns are dropped afterwards — in a pipeline the exit code of the
# probe was the one of `tr` (the stand, 2026-12-16: every step that expects a refusal of the router failed).
_ctl_via_ssh() {   # _ctl_via_ssh <python source> <path> [body]
    local out rc
    if [ $# -ge 3 ]; then out=$(dev_ssh "python3 -c $(printf %q "$1") '$2' '$3'" </dev/null); rc=$?
    else out=$(dev_ssh "python3 -c $(printf %q "$1") '$2'" </dev/null); rc=$?; fi
    printf '%s\n' "$out" | tr -d '\r'
    return "$rc"
}

ctl_get() {   # ctl_get </status | /profiles/<id> | /logs?lines=N>: the router control point, read inside devbox (a refusal: non-zero exit)
    if [ "$STAND_DELIVERY" = panel ]; then
        _ctl_via_ssh "$CTL_PY" "$1"
    else
        node "\$D exec -i --user dev \$(cid devbox) python3 -c $(printf %q "$CTL_PY") '$1' </dev/null"
    fi
}

CTL_POST_PY='import json, sys, urllib.error, urllib.request
conf = dict(line.rstrip("\n").split("=", 1) for line in open("/etc/g9s-devbox/vpn.conf") if "=" in line)
url = "http://%s:%s/g9s/vpn/v1%s" % (conf["G9S_VPN_ROUTER_IP"], conf["G9S_VPN_CTL_PORT"], sys.argv[1])
request = urllib.request.Request(url, data=sys.argv[2].encode("utf-8"), method="POST", headers={"Content-Type": "application/json"})
try:
    answer = urllib.request.urlopen(request, timeout=9)
    print(answer.status); sys.stdout.write(answer.read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    print(exc.code); sys.stdout.write(exc.read().decode("utf-8")); sys.exit(1)'

ctl_post() {   # ctl_post </profiles/<id>/connect> <json-body>: the status line, then the body; a refusal is a non-zero exit (a stand probe of the router's codes)
    if [ "$STAND_DELIVERY" = panel ]; then
        _ctl_via_ssh "$CTL_POST_PY" "$1" "$2"
    else
        node "\$D exec -i --user dev \$(cid devbox) python3 -c $(printf %q "$CTL_POST_PY") '$1' '$2' </dev/null"
    fi
}

# ---- scans of the one-time code (S-M20-C3), from the host shell of the node ---------------
# The code reaches the scanner through the standard input of one process of the
# container and never through an argument or a variable (its own command line
# and environment stay clean); the scanner leaves its own pid and its parent
# out of the /proc scan.
SCAN_PROC_PY='import os, sys
code = sys.stdin.readline().strip().encode()
mine = (os.getpid(), os.getppid())
hits = []
for name in sorted(os.listdir("/proc")):
    if not name.isdigit() or int(name) in mine:
        continue
    for what in ("cmdline", "environ"):
        try:
            data = open("/proc/%s/%s" % (name, what), "rb").read()
        except OSError:
            continue
        if code and code in data:
            hits.append("%s:%s" % (name, what))
print("proc-hits=%d %s" % (len(hits), " ".join(hits)))'

scan_proc() {   # scan_proc <service> [code]: processes of the container whose cmdline or environ holds the code
    node "printf '%s\\n' '$2' | \$D exec -i \$(cid $1) python3 -c $(printf %q "$SCAN_PROC_PY")"
}

# The code as a standalone token (no letter or digit next to it) in a text file. The stand (2026-12-16): the
# test code is six digits, and a plain substring search over binaries counted a Samba cache database and
# image caches as "files holding the code"; binaries that hold the bytes are reported, not asserted.
SCAN_FILES_PY='import os, re, sys
code = sys.stdin.read().strip().encode()
token = re.compile(rb"(?<![0-9A-Za-z])" + re.escape(code) + rb"(?![0-9A-Za-z])")
text_hits, binary_hits = [], []
for root in ("/etc", "/run", "/var", "/tmp"):
    for directory, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(directory, name)
            try:
                if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > 4 << 20:
                    continue
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            if not token.search(data):
                continue
            (binary_hits if b"\x00" in data[:8192] else text_hits).append(path)
print("text-hits=%d binary-hits=%d" % (len(text_hits), len(binary_hits)))
for path in text_hits[:5]:
    print("text: " + path)
for path in binary_hits[:5]:
    print("binary: " + path)'

scan_files() {   # scan_files <service> [code]: text files of the container (etc, run, var, tmp) that hold the code as a token
    node "printf '%s\\n' '$2' | \$D exec -i \$(cid $1) python3 -c $(printf %q "$SCAN_FILES_PY")"
}

scan_logs() {   # scan_logs <service> [code]: lines of the container journal that hold the code (docker logs from the host shell)
    node "printf '%s\\n' '$2' | { IFS= read -r c; n=\$(\$D logs \$(cid $1) 2>&1 | command grep -c -F -e \"\$c\" || true); echo \"log-hits=\$n\"; }"
}

otp_connect() {   # otp_connect <profile> [window s] [code] [close-after-code s]: `g9s-vpn connect` on a terminal; the verdict is read back with verdict_in
    local p=$1 window=${2:-200} code=${3-$STAND_OTP_CODE} close=${4:-0} extra=() extra_args= word
    [ "$close" -gt 0 ] && extra=(--close-after-code "$close")
    if [ "$STAND_DELIVERY" = panel ]; then
        STAND_OTP_CODE=$code python3 "$SCENARIOS/_otp_term.py" --prompt "OTP for $p: " --window "$window" "${extra[@]}" -- \
            ssh -tt -o BatchMode=yes -o ConnectTimeout=10 -i "$STAND_DEV_SSH_KEY" -p "$STAND_DEV_SSH_PORT" \
            "$STAND_DEV_SSH_USER@$STAND_DEV_SSH_HOST" "g9s-vpn connect $p"
    else
        # The words travel through one command line: each is quoted on its own, nothing when there is
        # nothing to quote. (`printf '%q'` with no argument prints '' — an empty positional argument
        # that made the terminal helper refuse with "exactly one of --cmd or --" in the local
        # delivery; found on the stand, 2026-12-16.)
        for word in "${extra[@]}"; do extra_args="$extra_args$(printf '%q ' "$word")"; done
        node "STAND_OTP_CODE=$(printf %q "$code") python3 \"\$R/tests/stand/p3v/scenarios/_otp_term.py\" --prompt 'OTP for $p: ' --window $window ${extra_args}--cmd \"\$D exec -i -t \$(cid devbox) g9s-vpn connect $p\""
    fi
}
