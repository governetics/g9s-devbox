#!/bin/bash
# g9s-devbox root bootstrap (P1). tini -g is PID 1; this script runs as
# root, validates persistent state and identity, materializes the central
# authorized_keys, ensures the unprivileged `dev` user, and execs
# `sshd -D -e` in the foreground.
#
# Contract (D-002):
#   - env and public keys are validated BEFORE any state mutation;
#   - the bind root itself must be root:root 0755 — checked
#     unconditionally on every start, BEFORE the known/empty branching
#     (recreate included);
#   - first boot on an empty prepared tree seeds the ed25519 host key and
#     writes the root-owned identity marker (schema 1, numeric UID/GID);
#   - with an existing marker the host key is never regenerated: loss,
#     corruption, UID/GID/schema mismatch, bad modes/owners, or an unknown
#     non-empty state fail BEFORE sshd starts (fail-loud, stderr + exit);
#   - state inspection is fail-closed and newline-safe: a missing or
#     failing find(1), or a top-level name outside home/workspaces/system/
#     services/lost+found, refuses the start (GNU find -printf is the
#     Debian contract); the top-level scan is unconditional — it runs on
#     every start, after the root owner/mode check and BEFORE the
#     known/empty branching, so a known state with an extra top-level
#     entry refuses too (nested emptiness is a no-marker-only concern);
#   - symlinks are refused for the identity marker and every top root
#     (system, system/ssh, services, home, workspaces) before the
#     -d/owner/mode checks: [ -e ]/[ -d ]/stat follow symlinks, so the
#     right stat bits on a link target must not pass;
#   - the central root-owned authorized_keys lives at
#     /etc/ssh/devbox/authorized_keys on the CONTAINER LAYER (ephemeral):
#     env is the authority, the file is a start-time materialization,
#     atomically re-created from DEVBOX_RUNTIME_AUTHORIZED_KEYS on every
#     start. OpenSSH reads AuthorizedKeysFile under the target user's
#     identity (temporarily_use_uid), so dev must traverse the parent and
#     read the file — impossible under system/ 0700, and that denial is
#     contract (host keys, identity marker), not a defect to relax. The
#     parent is a regular root:root 0755 directory (checked/created
#     fail-closed, non-recursive, symlink-refused), the file is root:root
#     0644 (public keys are not secrets), and the atomic mv replaces the
#     destination without ever writing through a symlink. A stale
#     authorized_keys left under system/ by older versions is neither
#     read nor deleted here (operator-side cleanup is a separate act);
#   - /run/sshd (sshd privilege separation) is ensured fail-closed and
#     idempotently: symlink refusal and type check, a die-guarded
#     non-recursive mkdir only when the path is absent (a restart of the
#     same container must not die on the already-present directory), then
#     an unconditional root:root 0755 owner/mode check;
#   - the route barrier (D-004 (в)) exists only with
#     DEVBOX_RUNTIME_ROUTE_BARRIER=1 (the with-vpn variant): before `sshd -t`
#     the entrypoint polls the route-init readiness record of THIS network
#     namespace and reads the policy routes back itself; a record failed in
#     this namespace, any mismatch or the timeout is fail-before-sshd.
#     Standalone (any other value) logs one line and is untouched. Once the
#     barrier has passed, the VPN client configuration /etc/g9s-devbox/vpn.conf
#     is materialized on the container layer (router address from
#     DEVBOX_RUNTIME_ROUTER_IP, root:root 0755/0644, atomically re-created on
#     every start; the variable unset or not an IPv4 literal is
#     fail-before-sshd): the container environment does not reach SSH
#     sessions, so the `g9s-vpn` client of the dev user reads a file. A
#     barrier death names the recovery: route-init is a permanent service and
#     rejoins by itself; a repeating refusal means switching the project to
#     the template without VPN;
#   - no recursive chown/chmod anywhere; nothing is deleted.
#
# The runtime env names are DEVBOX_RUNTIME_* (mapped in compose) so the
# panel env_file carrying DEVBOX_* originals is never shadowed.

set -euo pipefail

STATE_ROOT=/var/lib/devbox
SYSTEM_DIR=$STATE_ROOT/system
SERVICES_DIR=$STATE_ROOT/services
HOME_DIR=$STATE_ROOT/home
WORKSPACES_DIR=$STATE_ROOT/workspaces
SSH_DIR=$SYSTEM_DIR/ssh
IDENTITY=$SYSTEM_DIR/identity
HOST_KEY=$SSH_DIR/ssh_host_ed25519_key
HOST_KEY_PUB=${HOST_KEY}.pub
SCHEMA_VERSION=1
DEV_USER=dev
# Ephemeral runtime trust path (container layer, not the bind): OpenSSH
# reads AuthorizedKeysFile as the target user, so it cannot live in system/.
AUTH_DIR=/etc/ssh/devbox
AUTHORIZED_KEYS=$AUTH_DIR/authorized_keys

log() { echo "devbox-entrypoint: $*"; }
die() { echo "devbox-entrypoint: FATAL: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Phase 1 — validate inputs. No state mutation happens before this passes.
# ---------------------------------------------------------------------------

[ "$(id -u)" -eq 0 ] || die "must run as root (tini entrypoint)"

for var in DEVBOX_RUNTIME_UID DEVBOX_RUNTIME_GID DEVBOX_RUNTIME_AUTHORIZED_KEYS; do
  eval "value=\${$var-}"
  [ -n "$value" ] || die "$var is not set (compose maps it from DEVBOX_* inputs)"
done

case "$DEVBOX_RUNTIME_UID" in ''|*[!0-9]*) die "DEVBOX_RUNTIME_UID must be numeric, got '$DEVBOX_RUNTIME_UID'";; esac
case "$DEVBOX_RUNTIME_GID" in ''|*[!0-9]*) die "DEVBOX_RUNTIME_GID must be numeric, got '$DEVBOX_RUNTIME_GID'";; esac
[ "$DEVBOX_RUNTIME_UID" -ge 1 ] || die "DEVBOX_RUNTIME_UID must be >= 1 (dev is non-root)"
[ "$DEVBOX_RUNTIME_GID" -ge 1 ] || die "DEVBOX_RUNTIME_GID must be >= 1"
command -v find > /dev/null 2>&1 || die "find(1) not found; empty-tree verification is impossible (fail-closed refusal)"

# Validate every non-blank line as an OpenSSH public key via ssh-keygen.
# '#' comment lines are rejected on purpose: descriptions belong in the key
# comment field, and the central list must contain only loadable keys.
validate_authorized_keys() {
  local lineno=0 keyfile
  keyfile=$(mktemp /tmp/devbox-keycheck.XXXXXX)
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    line=${line%$'\r'}
    case "$line" in
      '') continue ;;
      '#'*) echo "line $lineno: comment lines are not allowed in DEVBOX_RUNTIME_AUTHORIZED_KEYS" >&2; return 1 ;;
    esac
    printf '%s\n' "$line" > "$keyfile"
    if ! ssh-keygen -lf "$keyfile" >/dev/null 2>&1; then
      echo "line $lineno: not a valid OpenSSH public key: $line" >&2
      return 1
    fi
  done <<< "$DEVBOX_RUNTIME_AUTHORIZED_KEYS"
  rm -f "$keyfile"
}
validate_authorized_keys || die "DEVBOX_RUNTIME_AUTHORIZED_KEYS failed validation; refusing to touch state"

KEY_COUNT=$(printf '%s\n' "$DEVBOX_RUNTIME_AUTHORIZED_KEYS" | sed 's/\r$//' | grep -c '[^[:space:]]' || true)
[ "$KEY_COUNT" -ge 1 ] || die "DEVBOX_RUNTIME_AUTHORIZED_KEYS contains no keys"

# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------

# stat-based owner/mode assertion: check_mode_owner <path> <uid> <gid> <mode>
check_mode_owner() {
  local actual
  actual=$(stat -c '%u %g %a' "$1" 2>/dev/null) || die "cannot stat $1"
  [ "$actual" = "$2 $3 $4" ] || die "$1 has owner/mode '$actual', expected '$2 $3 $4'"
}

# Atomic root-owned file write: write_atomic <dest> <mode> <stdin>
write_atomic() {
  local dest=$1 mode=$2 tmp
  tmp=$(mktemp "${dest}.tmp.XXXXXX")
  cat > "$tmp"
  chown 0:0 "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$dest"
}

# Parse the identity marker without eval: strict key=value, numeric values,
# no duplicates, no unknown keys. Sets parsed_schema/parsed_uid/parsed_gid.
read_marker() {
  parsed_schema= parsed_uid= parsed_gid=
  local lineno=0 key value
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    [ -n "$line" ] || continue
    case "$line" in
      schema=*|uid=*|gid=*) ;;
      *) echo "identity marker line $lineno: unknown content '$line'" >&2; return 1 ;;
    esac
    key=${line%%=*}
    value=${line#*=}
    case "$value" in ''|*[!0-9]*) echo "identity marker line $lineno: non-numeric value '$line'" >&2; return 1 ;; esac
    case "$key" in
      schema) [ -z "$parsed_schema" ] || { echo "identity marker: duplicate key '$key'" >&2; return 1; }; parsed_schema=$value ;;
      uid)    [ -z "$parsed_uid" ]    || { echo "identity marker: duplicate key '$key'" >&2; return 1; }; parsed_uid=$value ;;
      gid)    [ -z "$parsed_gid" ]    || { echo "identity marker: duplicate key '$key'" >&2; return 1; }; parsed_gid=$value ;;
    esac
  done < "$1"
  [ -n "$parsed_schema" ] && [ -n "$parsed_uid" ] && [ -n "$parsed_gid" ] || {
    echo "identity marker $1: missing schema/uid/gid" >&2; return 1;
  }
}

# ---------------------------------------------------------------------------
# Route barrier (with-vpn only; D-004 (в)). Waits, before sshd, for the
# readiness record written by the permanent route-init service that shares
# this network namespace, then reads back the routing half of the policy
# itself. The image has no NET_ADMIN, so the nftables half of the SSH return
# path is not readable here: it is attested by the sha256 that route-init
# recorded from its own listing (the full proof is the real SSH reconnect
# probe, not this barrier).
#   - DEVBOX_RUNTIME_ROUTE_BARRIER=1 enables it; with any other value one
#     line is logged and the standalone behaviour is untouched;
#   - ready = a record of THIS netns identity with state enabled. Anything
#     else is polled up to DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT seconds
#     (default 180) exactly like a missing record: when devbox is recreated
#     the previous record (another namespace) is still there when devbox
#     starts, and route-init — the permanent keeper of this namespace,
#     restarted by its policy — rewrites it for this namespace a moment
#     later; disabled and failed in another namespace are polled for the
#     same reason. The one final state is failed in THIS namespace:
#     route-init already ran here and refused, so the barrier dies at once
#     with the recorded reason. On timeout the barrier dies naming the last
#     observed state (absent, stale, disabled); both deaths log the
#     recovery hint: the permanent route-init rejoins by itself, and a
#     repeating refusal means switching the project to the template without
#     VPN (the container logs of the node are not reachable from the
#     panel). A record that does not parse strictly is a refusal, never a
#     wait;
#   - after the readback, the VPN client configuration /etc/g9s-devbox/vpn.conf
#     (G9S_VPN_ROUTER_IP from DEVBOX_RUNTIME_ROUTER_IP, G9S_VPN_CTL_PORT=9900)
#     is materialized on the container layer: the directory root:root 0755
#     (fail-closed, non-recursive, symlink-refused, the form of
#     /etc/ssh/devbox) and the file root:root 0644 written atomically. The
#     router address is not a secret (it is the container's DNS resolver as
#     well); the variable unset or not an IPv4 literal is a death before
#     sshd — never a client that guesses an address. Standalone writes
#     nothing: no directory, no file;
#   - readback, each a die before sshd: the IPv4 default goes via the
#     router on the transit device; no IPv6 default; rule 100 carries the
#     fwmark; an unmarked lookup leaves via the router, a marked one via
#     the recorded original gateway; the reverse-path filter of the original
#     device is not strict (strict drops inbound SSH once the default route
#     leaves through the router); the embedded resolver answers a
#     fake-range address for the probe name (the effective upstream is the
#     router, not a literal of resolv.conf).
# JSON parsing and the DNS query run under python3 -I (stdlib only).
# DEVBOX_RUNTIME_ROUTE_STATE_DIR is a seam for the test suite's probes only;
# production never sets it: the record is read through the existing bind.
# ---------------------------------------------------------------------------
route_barrier() {
  local enabled=${DEVBOX_RUNTIME_ROUTE_BARRIER-}
  if [ "$enabled" != "1" ]; then
    log "route barrier: off"
    return 0
  fi
  local timeout=${DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT-180}
  case "$timeout" in ''|*[!0-9]*) die "route barrier: DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT must be an integer, got '$timeout'" ;; esac
  local dir=${DEVBOX_RUNTIME_ROUTE_STATE_DIR-/var/lib/devbox/services/vpn/route-init}
  local readiness=$dir/readiness.json
  local recovery='recovery: route-init is a permanent service and rejoins by itself; if this repeats, switch the project to the template without VPN and deploy, or read the route-init log in a local installation (runbook P3V)'
  local deadline=$((SECONDS + timeout)) last=absent
  # The two python3 steps write their result (or their reason) to a temp
  # file: a here-document with parentheses cannot sit inside $(...) on
  # every bash the image or the probes may use.
  local parsed answers
  parsed=$(mktemp /tmp/devbox-route-barrier.XXXXXX) || die "route barrier: cannot create a temporary file"
  local fields line b_state= b_netns= b_router= b_transit= b_gw= b_dev= b_nft= b_reason= b_fresh= b_rpf= b_rpf_values= netns
  # Ready means: a record that parses strictly, state enabled, the identity
  # of THIS namespace, written since this container started. Everything else
  # is an initial state of the paired
  # recreate and is polled like a missing record (route-init starts after
  # devbox is running and rewrites the record for this namespace later):
  # absent, a record of another (previous) namespace, disabled, or failed
  # in another namespace. One state is final
  # at once: failed in THIS namespace — route-init already ran here and
  # refused; no second run will come.
  #
  # The identity alone does not make a record this namespace's: the kernel
  # hands the inode number of a freed network namespace to the next one it
  # creates. Measured on the stand (2026-12-16): devbox and route-init were
  # recreated together; the record of the previous namespace carried the
  # number of the new one; the barrier took it as ready at once, read the
  # default route still direct and refused — twice, until the keeper of the
  # new namespace had rewritten the record (fail-closed, but two restarts of
  # devbox on every such start). A record written before this container
  # started cannot be this namespace's: route-init joins this namespace only
  # after devbox has started. The record's own second is compared with the
  # start of this entrypoint ($SECONDS), one second of tolerance.
  while :; do
  if [ -e "$readiness" ]; then
  if ! python3 -I - "$readiness" "$SECONDS" <<'PY' > "$parsed" 2>&1; then
# g9s-barrier-json: strict reader of readiness.json -> key=value lines. Any
# deviation (unknown schema, extra or missing key, state outside the
# dictionary, an enabled record with an incomplete readback) is a refusal
# on stderr, exit 1 — the same dictionary the route-init reader accepts.
import calendar, ipaddress, json, os, re, sys, time

KEYS = {"schema", "state", "netns", "router_ip", "transit_dev", "orig", "ssh_return",
        "dns_probe", "readback", "reason", "enabled_at", "version"}
CHECKS = ("default", "ipv6", "fwmark", "marked_route", "nft", "dns")
DEV = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
CONF = "/proc/sys/net/ipv4/conf"

def refuse(reason):
    sys.stderr.write("readiness: %s\n" % reason)
    sys.exit(1)

def ipv4(value):
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False

try:
    if os.path.islink(sys.argv[1]):
        refuse("%s is a symlink; symlinks on the state tree are refused" % sys.argv[1])
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        text = handle.read()
except (OSError, IndexError) as exc:
    refuse("unreadable: %s" % exc)
try:
    data = json.loads(text)
except ValueError as exc:
    refuse("not JSON: %s" % exc)
if not isinstance(data, dict):
    refuse("not a JSON object")
if set(data) != KEYS:
    refuse("key set differs: missing %s, unknown %s" % (sorted(KEYS - set(data)), sorted(set(data) - KEYS)))
if type(data["schema"]) is not int or data["schema"] != 1:
    refuse("schema %r is not supported" % (data["schema"],))
state = data["state"]
if state not in ("enabled", "disabled", "failed"):
    refuse("state %r outside the dictionary" % (state,))
if not (isinstance(data["netns"], str) and re.match(r"^net:\[\d+\]$", data["netns"])):
    refuse("netns %r" % (data["netns"],))
if not ipv4(data["router_ip"]):
    refuse("router_ip %r" % (data["router_ip"],))
transit = data["transit_dev"]
if transit is not None and not (isinstance(transit, str) and DEV.match(transit)):
    refuse("transit_dev %r" % (transit,))
orig = data["orig"]
if not isinstance(orig, dict) or set(orig) != {"gateway", "dev"} or not ipv4(orig["gateway"]) \
        or not (isinstance(orig["dev"], str) and DEV.match(orig["dev"])):
    refuse("orig %r" % (orig,))
ssh_return = data["ssh_return"]
if not isinstance(ssh_return, dict) or set(ssh_return) != {"mark", "table", "nft_table", "nft_sha256"} \
        or ssh_return["mark"] != "0x5348" or type(ssh_return["table"]) is not int \
        or ssh_return["table"] != 5348 or ssh_return["nft_table"] != "inet g9s_ssh_return" \
        or not (isinstance(ssh_return["nft_sha256"], str)
                and (ssh_return["nft_sha256"] == "" or re.match(r"^[0-9a-f]{64}$", ssh_return["nft_sha256"]))):
    refuse("ssh_return %r" % (ssh_return,))
probe = data["dns_probe"]
if not isinstance(probe, dict) or set(probe) != {"name", "range"} \
        or probe["name"] != "g9s-route-probe.invalid" or probe["range"] != "198.18.0.0/15":
    refuse("dns_probe %r" % (probe,))
readback = data["readback"]
if not isinstance(readback, dict) or set(readback) != set(CHECKS) \
        or any(readback[key] is not None and type(readback[key]) is not bool for key in CHECKS):
    refuse("readback %r" % (readback,))
reason = data["reason"]
if reason is not None and not (isinstance(reason, str) and reason):
    refuse("reason %r" % (reason,))
if state == "enabled" and (any(readback[key] is not True for key in CHECKS) or transit is None
                           or reason is not None or ssh_return["nft_sha256"] == ""):
    refuse("state enabled with an incomplete record: readback %r, transit_dev %r" % (readback, transit))
if state == "failed" and not reason:
    refuse("state failed without a reason")
# fresh: an enabled record written since the entrypoint started (its age in
# seconds is the second argument). The identity of a namespace is reused by
# the kernel; a record older than this container is of a previous namespace,
# whatever identity it carries.
enabled_epoch = None
if data["enabled_at"] is not None:
    if not isinstance(data["enabled_at"], str):
        refuse("enabled_at %r" % (data["enabled_at"],))
    try:
        enabled_epoch = calendar.timegm(time.strptime(data["enabled_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        refuse("enabled_at %r is not an UTC second" % (data["enabled_at"],))
started = int(time.time()) - int(sys.argv[2]) - 1 if len(sys.argv) > 2 else None
fresh = state == "enabled" and enabled_epoch is not None and (started is None or enabled_epoch >= started)
if not isinstance(data["version"], str) or not data["version"]:
    refuse("version %r" % (data["version"],))
for key, value in (("state", state), ("netns", data["netns"]), ("router_ip", data["router_ip"]),
                   ("transit_dev", transit), ("orig_gateway", orig["gateway"]), ("orig_dev", orig["dev"]),
                   ("nft_sha256", ssh_return["nft_sha256"]), ("reason", reason)):
    print("%s=%s" % (key, "" if value is None else " ".join(str(value).split())))
print("fresh=%s" % fresh)
# The reverse-path filter the kernel applies to packets arriving on the
# original device: the stricter of net.ipv4.conf.all.rp_filter and of the
# device (0 off, 1 strict, 2 loose). The effective value, then the two that
# make it (or why one cannot be read): a value outside 0, 1, 2 is unknown too.
def rp_filter(name):
    path = "%s/%s/rp_filter" % (CONF, name)
    try:
        with open(path, "r", encoding="ascii") as handle:
            value = handle.read().strip()
    except OSError as exc:
        return "unreadable (%s)" % " ".join(str(exc).split())
    return value if value in ("0", "1", "2") else "unknown %r" % " ".join(value.split())
rp_all, rp_dev = rp_filter("all"), rp_filter(orig["dev"])
print("rp_filter=%s" % (max(int(rp_all), int(rp_dev)) if rp_all in ("0", "1", "2") and rp_dev in ("0", "1", "2")
                        else "unknown"))
print("rp_filter_values=all %s; %s %s" % (rp_all, orig["dev"], rp_dev))
PY
    die "route barrier: readiness record rejected: $(echo "$(< "$parsed")")"
  fi
  fields=$(< "$parsed")
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in
      state=*) b_state=${line#state=} ;;
      netns=*) b_netns=${line#netns=} ;;
      router_ip=*) b_router=${line#router_ip=} ;;
      transit_dev=*) b_transit=${line#transit_dev=} ;;
      orig_gateway=*) b_gw=${line#orig_gateway=} ;;
      orig_dev=*) b_dev=${line#orig_dev=} ;;
      nft_sha256=*) b_nft=${line#nft_sha256=} ;;
      reason=*) b_reason=${line#reason=} ;;
      fresh=*) b_fresh=${line#fresh=} ;;
      rp_filter=*) b_rpf=${line#rp_filter=} ;;
      rp_filter_values=*) b_rpf_values=${line#rp_filter_values=} ;;
      *) die "route barrier: unexpected line from the readiness parser: $line" ;;
    esac
  done <<< "$fields"
  netns=$(readlink /proc/self/ns/net) || die "route barrier: cannot read the netns identity"
  if [ "$b_state" = "enabled" ] && [ "$netns" = "$b_netns" ] && [ "$b_fresh" = "True" ]; then
    break
  fi
  if [ "$netns" = "$b_netns" ]; then
    if [ "$b_state" = "failed" ]; then
      log "route barrier: $recovery"
      die "route barrier: route-init failed in this netns${b_reason:+ (reason: $b_reason)}"
    fi
    if [ "$b_state" = "enabled" ]; then
      last=stale-record  # enabled before this container started: a previous namespace that carried this number
    else
      last=$b_state
    fi
  else
    last=stale
  fi
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    log "route barrier: $recovery"
    die "route barrier: timed out after ${timeout}s waiting for $readiness (last observed: $last)"
  fi
  sleep 1
  done
  local default4 default6 rules route marked found=0
  default4=$(ip -4 route show default) || die "route barrier: ip -4 route show default failed"
  set -- $default4; default4=$*
  [ "$default4" = "default via $b_router dev $b_transit" ] \
    || die "route barrier: default route is '$default4', expected 'default via $b_router dev $b_transit'"
  default6=$(ip -6 route show default) || die "route barrier: ip -6 route show default failed"
  [ -z "${default6//[[:space:]]/}" ] || die "route barrier: an IPv6 default route is present (policy bypass): $(echo $default6)"
  rules=$(ip rule show) || die "route barrier: ip rule show failed"
  while IFS= read -r line; do
    if [[ "$line" == "100:"*"fwmark 0x5348"* && "$line" == *"lookup 5348"* ]]; then found=1; fi
  done <<< "$rules"
  [ "$found" -eq 1 ] || die "route barrier: the fwmark rule 100 (0x5348 -> table 5348) is missing"
  route=$(ip route get 192.0.2.1) || die "route barrier: ip route get 192.0.2.1 failed"
  [[ "$route" == *"via $b_router dev $b_transit"* ]] \
    || die "route barrier: an unmarked route to 192.0.2.1 does not leave via $b_router dev $b_transit: $(echo $route)"
  marked=$(ip route get 192.0.2.1 mark 0x5348) || die "route barrier: ip route get 192.0.2.1 mark 0x5348 failed"
  [[ "$marked" == *"via $b_gw dev $b_dev"* ]] \
    || die "route barrier: a marked route to 192.0.2.1 does not return via the original gateway $b_gw dev $b_dev: $(echo $marked)"
  # Inbound SSH: a strict reverse-path filter drops every arriving packet
  # whose way back to its source leaves through another device — from the
  # moment the default route leaves through the router, every SSH packet of
  # the operator's terminal arriving on the original device (measured on the
  # stand, 2026-12-16), and no marked reply ever answers it. route-init makes
  # the filter not strict before the default changes; read here again,
  # because sshd is what this barrier holds back.
  case "$b_rpf" in
    0|2) ;;
    1) die "route barrier: the reverse-path filter is strict on $b_dev ($b_rpf_values): inbound SSH would be dropped while the default route leaves via $b_router dev $b_transit" ;;
    *) die "route barrier: the reverse-path filter of $b_dev is unknown ($b_rpf_values)" ;;
  esac
  if ! python3 -I - <<'PY' > "$parsed" 2>&1; then
# g9s-barrier-dns: one A query for the probe name through the embedded
# resolver of this netns (never a literal of resolv.conf); exit 0 with the
# addresses only when every answer lies in the fake-ip range.
import ipaddress, secrets, socket, struct, sys

SERVER, PORT = "127.0.0.11", 53
NAME = "g9s-route-probe.invalid"
RANGE = ipaddress.ip_network("198.18.0.0/15")

def skip_name(data, offset):
    # The checks of the shared codec (vpnlib.dnsprobe), kept in step by the
    # cross test: the datagram's boundary, a pointer only to an EARLIER
    # position, at most 16 jumps, no reserved label type.
    end, jumps = None, 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or jumps >= 16:
                raise ValueError("bad compression pointer")
            if end is None:
                end = offset + 2
            target = ((length & 0x3F) << 8) | data[offset + 1]
            if target >= offset:
                raise ValueError("forward compression pointer")
            offset = target
            jumps += 1
            continue
        if length & 0xC0:
            raise ValueError("reserved label type")
        offset += 1
        if length == 0:
            return offset if end is None else end
        offset += length

def parse(data, qid):
    if len(data) < 12:
        raise ValueError("short header")
    rid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        raise ValueError("transaction id mismatch")
    if not flags & 0x8000:
        raise ValueError("not a response")
    if flags & 0x0200:
        raise ValueError("truncated response")
    offset = 12
    for _ in range(qdcount):
        offset = skip_name(data, offset) + 4
    addresses = []
    for _ in range(ancount):
        offset = skip_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated record")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise ValueError("truncated rdata")
        if rtype == 1 and rclass == 1 and rdlength == 4:
            addresses.append(socket.inet_ntoa(data[offset:offset + 4]))
        offset += rdlength
    if flags & 0xF:
        raise ValueError("rcode %d" % (flags & 0xF))
    return addresses

qid = secrets.randbits(16)
query = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) \
    + b"".join(bytes([len(part)]) + part.encode("ascii") for part in NAME.split(".")) \
    + b"\x00" + struct.pack("!HH", 1, 1)
addresses, reason = [], "no attempt"
for _attempt in range(2):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.sendto(query, (SERVER, PORT))
            data, _peer = sock.recvfrom(4096)
        addresses = parse(data, qid)
        reason = None
        break
    except (OSError, ValueError, struct.error) as exc:
        reason = str(exc)
if reason is not None:
    sys.stderr.write("dns probe: %s @ %s:%d: %s\n" % (NAME, SERVER, PORT, reason))
    sys.exit(1)
if not addresses or not all(ipaddress.ip_address(address) in RANGE for address in addresses):
    sys.stderr.write("dns probe: answers %s for %s are not inside %s\n" % (addresses, NAME, RANGE))
    sys.exit(1)
print(" ".join(addresses))
PY
    die "route barrier: DNS probe failed (no fake-range address from 127.0.0.11 for g9s-route-probe.invalid): $(echo "$(< "$parsed")")"
  fi
  answers=$(< "$parsed")
  rm -f "$parsed"
  log "route barrier: passed (default via $b_router dev $b_transit; fwmark rule 100 present; marked return via $b_gw dev $b_dev; reverse-path filter $b_rpf on $b_dev; nft table attested by route-init sha256 ${b_nft:0:12}; dns $answers)"
  # VPN client configuration (D-004, Amendment A-7): the `g9s-vpn` client of
  # the dev user's terminal reads the router's control address from a file —
  # the container environment does not reach SSH sessions. The address is
  # not a secret (it is the container's DNS resolver as well). The value is
  # validated as a dotted quad in pure bash — four decimal octets 0-255, no
  # leading zeros, nothing else — before anything is written; a missing or
  # malformed value is a death before sshd, never a client that guesses.
  local router=${DEVBOX_RUNTIME_ROUTER_IP-} rest octet n=0 conf_dir=/etc/g9s-devbox
  [ -n "$router" ] || die "route barrier: DEVBOX_RUNTIME_ROUTER_IP is not set (compose maps it from VPN_ROUTER_TRANSIT_IP in the with-vpn variants)"
  rest=$router
  for _ in 1 2 3 4; do
    n=$((n + 1))
    case "$rest" in
      *.*)
        [ "$n" -lt 4 ] || die "route barrier: DEVBOX_RUNTIME_ROUTER_IP must be an IPv4 address, got '$router'"
        octet=${rest%%.*}
        rest=${rest#*.}
        ;;
      *)
        [ "$n" -eq 4 ] || die "route barrier: DEVBOX_RUNTIME_ROUTER_IP must be an IPv4 address, got '$router'"
        octet=$rest
        ;;
    esac
    case "$octet" in ''|*[!0-9]*|0?*) die "route barrier: DEVBOX_RUNTIME_ROUTER_IP must be an IPv4 address, got '$router'" ;; esac
    [ "${#octet}" -le 3 ] && [ "$octet" -le 255 ] || die "route barrier: DEVBOX_RUNTIME_ROUTER_IP must be an IPv4 address, got '$router'"
  done
  # The directory: a regular root:root 0755 directory only — symlink first,
  # then type, then owner/mode; the create is non-recursive and guarded (the
  # same fail-closed form as /etc/ssh/devbox above). A restart of the same
  # container finds the directory present and rewrites the file atomically.
  if [ -e "$conf_dir" ] || [ -L "$conf_dir" ]; then
    [ ! -L "$conf_dir" ] || die "$conf_dir is a symlink; symlinks on the VPN client configuration path are refused"
    [ -d "$conf_dir" ] || die "$conf_dir exists but is not a directory"
  else
    mkdir "$conf_dir" || die "cannot create $conf_dir"
    chown 0:0 "$conf_dir" || die "cannot make root the owner of $conf_dir"
    chmod 0755 "$conf_dir" || die "cannot set the mode of $conf_dir"
  fi
  check_mode_owner "$conf_dir" 0 0 755
  # Every failure of the write is a death with a line of its own — never a
  # silent exit through set -e.
  printf 'G9S_VPN_ROUTER_IP=%s\nG9S_VPN_CTL_PORT=%s\n' "$router" 9900 | write_atomic "$conf_dir/vpn.conf" 644 \
    || die "route barrier: cannot write $conf_dir/vpn.conf"
  [ ! -L "$conf_dir/vpn.conf" ] || die "$conf_dir/vpn.conf is a symlink after materialization"
  check_mode_owner "$conf_dir/vpn.conf" 0 0 644
  log "VPN client configuration materialized: $conf_dir/vpn.conf (router $router, control port 9900)"
}

# ---------------------------------------------------------------------------
# Phase 2 — state machine: known marker / empty first boot / unknown state.
# ---------------------------------------------------------------------------

[ -d "$STATE_ROOT" ] || die "$STATE_ROOT does not exist; run scripts/host-prep.sh on the host first"

# Root trust boundary: the bind root itself must be root:root 0755 on every
# start — known recreate and empty first boot alike — before any branching.
check_mode_owner "$STATE_ROOT" 0 0 755

# Top-level unknown-state scan, unconditional (closes the no-marker-only
# asymmetry): same fail-closed, newline-safe form as host-prep — the
# allowed-name decision is made BY find itself (a fixed -printf marker,
# -quit after the first), entry names never feed shell parsing, and any
# nonzero find rc is FATAL. Runs after the root owner/mode check and
# BEFORE the known/empty branching: a known state with an extra top-level
# entry refuses too. Nested emptiness below stays no-marker-only.
top_rc=0
top_mark=$(find "$STATE_ROOT" -mindepth 1 -maxdepth 1 \
             ! -name home ! -name workspaces ! -name system \
             ! -name services ! -name lost+found \
             -printf 'unexpected-entry\n' -quit) || top_rc=$?
[ "$top_rc" -eq 0 ] || die "find failed under $STATE_ROOT (rc=$top_rc); cannot verify tree state; refusing to start"
if [ "$top_mark" = "unexpected-entry" ]; then
  die "unknown non-empty state: an entry other than home/workspaces/system/services/lost+found exists under $STATE_ROOT; refusing to start (known and empty states alike)"
fi

if [ -e "$IDENTITY" ]; then
  # Known identity: verify everything, mutate only the central key list.
  # Symlink first: [ -e ]/[ -f ]/stat follow links, so the marker is
  # accepted only as a real regular root-owned file, never a link to one.
  [ ! -L "$IDENTITY" ] || die "$IDENTITY is a symlink; symlinks on the state tree are refused"
  [ -f "$IDENTITY" ] || die "$IDENTITY exists but is not a regular file"
  read_marker "$IDENTITY" || die "identity marker at $IDENTITY is unreadable/corrupt; refusing to start sshd"
  [ "$parsed_schema" = "$SCHEMA_VERSION" ] || die "identity marker schema $parsed_schema != supported $SCHEMA_VERSION; explicit migration required"
  [ "$parsed_uid" = "$DEVBOX_RUNTIME_UID" ] || die "identity marker uid $parsed_uid != DEVBOX_RUNTIME_UID $DEVBOX_RUNTIME_UID; explicit migration required"
  [ "$parsed_gid" = "$DEVBOX_RUNTIME_GID" ] || die "identity marker gid $parsed_gid != DEVBOX_RUNTIME_GID $DEVBOX_RUNTIME_GID; explicit migration required"
  check_mode_owner "$IDENTITY" 0 0 600

  # Type first — symlink, then directory — then owner/mode: a symlink or
  # any non-directory carrying the right stat bits (stat follows links)
  # must not pass the checks below.
  [ ! -L "$SYSTEM_DIR" ] || die "$SYSTEM_DIR is a symlink; symlinks on the state tree are refused"
  [ -d "$SYSTEM_DIR" ] || die "$SYSTEM_DIR missing with marker present (damaged state)"
  [ ! -L "$SSH_DIR" ] || die "$SSH_DIR is a symlink; symlinks on the state tree are refused"
  [ -d "$SSH_DIR" ] || die "$SSH_DIR missing with marker present: host keys lost"
  [ ! -L "$SERVICES_DIR" ] || die "$SERVICES_DIR is a symlink; symlinks on the state tree are refused"
  [ -d "$SERVICES_DIR" ] || die "$SERVICES_DIR missing with marker present (damaged state)"
  [ ! -L "$HOME_DIR" ] || die "$HOME_DIR is a symlink; symlinks on the state tree are refused"
  [ -d "$HOME_DIR" ] || die "$HOME_DIR missing with marker present (damaged state)"
  [ ! -L "$WORKSPACES_DIR" ] || die "$WORKSPACES_DIR is a symlink; symlinks on the state tree are refused"
  [ -d "$WORKSPACES_DIR" ] || die "$WORKSPACES_DIR missing with marker present (damaged state)"
  check_mode_owner "$SYSTEM_DIR" 0 0 700
  check_mode_owner "$SSH_DIR" 0 0 700
  check_mode_owner "$SERVICES_DIR" 0 0 700
  check_mode_owner "$HOME_DIR" "$DEVBOX_RUNTIME_UID" "$DEVBOX_RUNTIME_GID" 750
  check_mode_owner "$WORKSPACES_DIR" "$DEVBOX_RUNTIME_UID" "$DEVBOX_RUNTIME_GID" 750

  [ -f "$HOST_KEY" ] || die "host key $HOST_KEY lost (marker present); seed-only policy refuses to regenerate; restore from backup or rebuild identity explicitly"
  check_mode_owner "$HOST_KEY" 0 0 600
  ssh-keygen -y -P '' -f "$HOST_KEY" > /dev/null 2>&1 || die "host key $HOST_KEY is corrupt (does not load); refusing to start sshd"
  if [ ! -f "$HOST_KEY_PUB" ]; then
    # The .pub is derived material: rebuild it from the intact private key.
    ssh-keygen -y -P '' -f "$HOST_KEY" | write_atomic "$HOST_KEY_PUB" 644
    log "re-derived $HOST_KEY_PUB from the intact private host key"
  fi
  log "state verified: marker schema $parsed_schema, uid/gid $parsed_uid/$parsed_gid; host key reused"
else
  # No marker: only a fully prepared EMPTY tree may bootstrap. The
  # top-level scan already ran unconditionally above; what remains here
  # is nested emptiness — fail-closed and newline-safe: nested content is
  # detected by a fixed -printf marker (a newline-only name is still
  # content), and any nonzero find rc is FATAL.
  for d in home workspaces system services; do
    dir=$STATE_ROOT/$d
    [ ! -L "$dir" ] || die "$dir is a symlink; symlinks on the state tree are refused"
    [ -d "$dir" ] || die "$dir missing; run scripts/host-prep.sh before first start"
    nested_rc=0
    nested_mark=$(find "$dir" -mindepth 1 -printf 'nested-content\n' -quit) || nested_rc=$?
    [ "$nested_rc" -eq 0 ] || die "find failed under $dir (rc=$nested_rc); cannot verify emptiness; refusing first boot"
    if [ "$nested_mark" = "nested-content" ]; then
      die "unknown non-empty state: $dir is not empty (nested content, dotfiles included) and no identity marker exists (restored tree?); adoption is an explicit operator decision"
    fi
  done
  check_mode_owner "$HOME_DIR" "$DEVBOX_RUNTIME_UID" "$DEVBOX_RUNTIME_GID" 750
  check_mode_owner "$WORKSPACES_DIR" "$DEVBOX_RUNTIME_UID" "$DEVBOX_RUNTIME_GID" 750
  check_mode_owner "$SYSTEM_DIR" 0 0 700
  check_mode_owner "$SERVICES_DIR" 0 0 700

  # First boot: seed the only host key (ed25519), then fix the marker.
  # A crash between the two leaves orphaned keys without a marker -> next
  # start hits the unknown-state branch above and fails loudly.
  mkdir "$SSH_DIR" || die "cannot create $SSH_DIR"
  chown 0:0 "$SSH_DIR"; chmod 0700 "$SSH_DIR"
  ssh-keygen -q -t ed25519 -N '' -f "$HOST_KEY" -C "devbox-host" \
    || die "host key generation failed"
  chown 0:0 "$HOST_KEY" "$HOST_KEY_PUB"
  chmod 0600 "$HOST_KEY"; chmod 0644 "$HOST_KEY_PUB"
  printf 'schema=%s\nuid=%s\ngid=%s\n' "$SCHEMA_VERSION" "$DEVBOX_RUNTIME_UID" "$DEVBOX_RUNTIME_GID" \
    | write_atomic "$IDENTITY" 600
  log "first boot: ed25519 host key seeded, identity marker written (schema $SCHEMA_VERSION, uid/gid $DEVBOX_RUNTIME_UID/$DEVBOX_RUNTIME_GID)"
fi

# ---------------------------------------------------------------------------
# Phase 3 — central authorized_keys: atomic root-owned materialization.
#
# The central list is EPHEMERAL (container layer), not persistent state:
# env is the single authority, and every start re-materializes the file.
# It must live where OpenSSH can read it AS THE TARGET USER: sshd checks
# AuthorizedKeysFile under temporarily_use_uid(dev), so the parent must be
# traversable and the file readable by dev — while system/ keeps its 0700
# root-only contract for host keys and the identity marker. Public keys
# are not secrets; root:root 0755/0644 gives dev exactly read access.
# ---------------------------------------------------------------------------

# Fail-closed, non-recursive parent handling: a regular root:root 0755
# directory only. Symlink first — [ -e ]/[ -d ]/stat follow links, so a
# link carrying the right stat bits must be refused before the checks.
if [ -e "$AUTH_DIR" ] || [ -L "$AUTH_DIR" ]; then
  [ ! -L "$AUTH_DIR" ] || die "$AUTH_DIR is a symlink; symlinks on the trust path are refused"
  [ -d "$AUTH_DIR" ] || die "$AUTH_DIR exists but is not a directory"
else
  # Non-recursive create: /etc/ssh must already exist (openssh-server
  # image layout); mkdir without -p refuses to invent missing parents.
  [ -d /etc/ssh ] || die "/etc/ssh missing; openssh-server image layout broken"
  mkdir "$AUTH_DIR" || die "cannot create $AUTH_DIR"
  chown 0:0 "$AUTH_DIR"
  chmod 0755 "$AUTH_DIR"
fi
check_mode_owner "$AUTH_DIR" 0 0 755

# Atomic materialization: mktemp in the verified parent, then mv -f —
# rename(2) over the destination replaces whatever sits there (a stray
# symlink included) and never writes through it.
printf '%s\n' "$DEVBOX_RUNTIME_AUTHORIZED_KEYS" | sed 's/\r$//' | write_atomic "$AUTHORIZED_KEYS" 644
[ ! -L "$AUTHORIZED_KEYS" ] || die "$AUTHORIZED_KEYS is a symlink after materialization"
check_mode_owner "$AUTHORIZED_KEYS" 0 0 644
log "central authorized_keys materialized: $KEY_COUNT key(s) at $AUTHORIZED_KEYS"

# ---------------------------------------------------------------------------
# Phase 4 — the unprivileged user (container layer, not persistent state).
# ---------------------------------------------------------------------------

if getent passwd "$DEV_USER" > /dev/null; then
  # Restart of the same container: the account already exists; only the
  # numeric identity may be checked, never silently rewritten.
  set -- $(getent passwd "$DEV_USER" | cut -d: -f3,4 | tr ':' ' ')
  [ "$1" = "$DEVBOX_RUNTIME_UID" ] || die "user $DEV_USER exists with uid $1 != DEVBOX_RUNTIME_UID $DEVBOX_RUNTIME_UID"
  [ "$2" = "$DEVBOX_RUNTIME_GID" ] || die "user $DEV_USER exists with gid $2 != DEVBOX_RUNTIME_GID $DEVBOX_RUNTIME_GID"
else
  getent group "$DEVBOX_RUNTIME_GID" > /dev/null || groupadd -g "$DEVBOX_RUNTIME_GID" "$DEV_USER"
  # -M: home already exists on the bind; -p '*': no usable password and not
  # a locked account (locked '!' would make sshd refuse pubkey logins with
  # UsePAM no).
  useradd -M -u "$DEVBOX_RUNTIME_UID" -g "$DEVBOX_RUNTIME_GID" \
    -d "$HOME_DIR" -s /bin/bash -p '*' "$DEV_USER" \
    || die "useradd $DEV_USER failed"
fi

# Writability of user areas and denial of system/services, tested as the
# real user (catches ro mounts and loosened modes, not just stat bits).
runuser -u "$DEV_USER" -- test -w "$HOME_DIR" || die "$DEV_USER cannot write $HOME_DIR"
runuser -u "$DEV_USER" -- test -w "$WORKSPACES_DIR" || die "$DEV_USER cannot write $WORKSPACES_DIR"

# The central list must be readable AS DEV: OpenSSH reads it under the
# target user's identity, so a root-readable-only file is exactly the
# reject-every-login failure this layout exists to prevent. Fail the
# start loudly instead of letting sshd come up broken.
runuser -u "$DEV_USER" -- test -r "$AUTHORIZED_KEYS" \
  || die "$DEV_USER cannot read $AUTHORIZED_KEYS; sshd would reject every login"

# denial_check <name> <flag> <dir>: exit 0 of `test <flag> <dir>` as dev
# means the denial is broken; exit 1 means denied (expected); anything else
# is an unexpected probe failure and must not read as "denied".
denial_check() {
  local what=$1 flag=$2 dir=$3 rc
  if runuser -u "$DEV_USER" -- test "$flag" "$dir" 2> /dev/null; then rc=0; else rc=$?; fi
  case "$rc" in
    0) die "$DEV_USER can $what $dir (permissions loosened)" ;;
    1) log "denied as expected: $DEV_USER cannot $what $dir" ;;
    *) die "traversal probe for $dir exited unexpectedly ($rc); refusing to treat as denied" ;;
  esac
}
denial_check read      -r "$SYSTEM_DIR"
denial_check traverse  -x "$SYSTEM_DIR"
denial_check read      -r "$SERVICES_DIR"
denial_check traverse  -x "$SERVICES_DIR"
# The central trust path must stay unwritable by dev (root:root 0755).
denial_check write     -w "$AUTH_DIR"

# ---------------------------------------------------------------------------
# Phase 5 — config test, then foreground sshd.
# ---------------------------------------------------------------------------

# sshd privilege separation dir: fail-closed, idempotent, NON-recursive
# guarded create (auth-path fix 2). A restart of the same container finds
# /run/sshd already present (same writable layer), so an unconditional
# mkdir dies on EEXIST; the create runs only when the path is absent.
# Symlink first: [ -e ]/[ -d ]/stat follow links, so a link must be
# refused before the type and owner/mode checks. The root:root 0755
# assertion after the branch is unconditional — known-present and
# just-created states alike.
if [ -e "/run/sshd" ] || [ -L "/run/sshd" ]; then
  [ ! -L "/run/sshd" ] || die "/run/sshd is a symlink; symlinks on the sshd runtime path are refused"
  [ -d "/run/sshd" ] || die "/run/sshd exists but is not a directory"
else
  mkdir /run/sshd || die "cannot create /run/sshd (privilege separation dir)"
  chown 0:0 "/run/sshd"
  chmod 0755 "/run/sshd"
fi
check_mode_owner "/run/sshd" 0 0 755

# with-vpn only (D-004 (в)): the route barrier is the last gate before
# sshd; standalone it logs one line and returns. It stays immediately
# before the config test — nothing below runs until the policy routes are
# proven.
route_barrier
sshd -t || die "sshd -t failed (config/host keys rejected)"

log "starting sshd -D -e"
exec /usr/sbin/sshd -D -e
