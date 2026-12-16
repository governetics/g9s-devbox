#!/bin/sh
# g9s-devbox policy router entrypoint (phase P3V). tini -g is PID 1; this
# script runs as root in the router's own netns, starts mihomo and the
# control process under a nanny, and ends with the exit code of mihomo.
# The router is the single point of policy (Amendment A-1 to D-004) and the
# single control point (Amendment A-7).
#
# Order (review delta RB-2):
#   0.  FIRST action, before any input is read or checked: load the static
#       FORWARD default-deny table as one atomic batch. ip_forward is
#       already 1 at this point: the sysctl is set by compose when the
#       container is created, /proc/sys is read-only in the container and
#       is never written here, so this table is what closes FORWARD from the
#       first moment of the process.
#   0b. capability probe: create and remove a TUN device and a throw-away
#       nft table with `ct mark set` in this netns -> capability-probe.
#   1-4. router_boot.py: manifests (one source per profile, strict set
#       validation, descriptor, route-shadowed) -> mihomo configuration on
#       the tmpfs -> `mihomo -t` -> escape rule 8990 -> full table (one
#       atomic batch) + structural readback -> ctl-targets.json for the
#       control process -> `ip_forward == 1` readback.
#   5.  the control process (router_ctl.py, the single control point,
#       stage A-2) under a nanny that restarts it every 5 s; then mihomo in
#       the background and a wait on it. The script stays the child of tini:
#       the exit code of mihomo is the exit code of the container, and a
#       crashed control process never touches the data plane (the reverse
#       holds too: the control point is unavailable while the router is
#       down, A-7 (7) 5).
# Every refusal is a named line on stderr and a non-zero exit; after one,
# mihomo is never started and FORWARD stays at policy drop until the netns
# dies. SIGTERM: tini kills the process group (the nanny, the control
# process, mihomo), sing-tun removes its rules 9000-9010 and table 2022;
# the FORWARD policy lives as long as the netns.

set -eu

NFT_DIR=/etc/g9s/nft
START_TABLE=$NFT_DIR/00-forward-drop.nft
RUN_DIR=/run/g9s-mihomo
BOOT=/usr/local/lib/g9svpn/router_boot.py
CTL=/usr/local/lib/g9svpn/router_ctl.py
CTL_RESTART=5
PROBE_TUN=g9s-probe
PROBE_TABLE=g9s_probe

log() { echo "router-entrypoint: $*"; }
die() { echo "router-entrypoint: FATAL: $*" >&2; exit 1; }

# (0) The first action: the static FORWARD default-deny table.
nft -f "$START_TABLE" || die "forward-drop: cannot load the static FORWARD default-deny table ($START_TABLE)"
log "forward-drop: static table inet g9s_router loaded (chain forward, policy drop)"

# Tools of the start; their absence is a broken image, not a condition to run in.
for tool in nft ip python3 mihomo; do
  command -v "$tool" > /dev/null 2>&1 || die "capability-probe: $tool not found in the image"
done
[ -c /dev/net/tun ] || die "capability-probe: /dev/net/tun is missing from the container"
[ -d "$RUN_DIR" ] || die "run-dir: $RUN_DIR is missing (the compose tmpfs of the router)"
[ -w "$RUN_DIR" ] || die "run-dir: $RUN_DIR is not writable"

# (0b) Capability probe in this netns (T1, T11): TUN create/remove and an
# nft table with `ct mark set` (needs nft_ct); each step is undone or the
# start is refused — a leaked probe object is not accepted either.
if ! ip tuntap add dev "$PROBE_TUN" mode tun; then
  die "capability-probe: cannot create a TUN device (NET_ADMIN / /dev/net/tun)"
fi
if ! ip tuntap del dev "$PROBE_TUN" mode tun; then
  die "capability-probe: cannot remove the probe TUN device $PROBE_TUN"
fi
if ! nft -f - <<EOF
table inet $PROBE_TABLE {
  chain output {
    type route hook output priority mangle;
    ct mark set 0x2023
  }
}
EOF
then
  die "capability-probe: cannot load an nft table with ct mark set (nft_ct / NET_ADMIN)"
fi
nft destroy table inet "$PROBE_TABLE" || die "capability-probe: cannot remove the probe nft table $PROBE_TABLE"
log "capability-probe: TUN device and nft ct mark set verified and removed"

# (1)-(4) Manifests, configuration, escape rule, full firewall, control
# targets, ip_forward.
python3 "$BOOT" || die "start: router_boot.py refused the start (the router-boot FATAL line above names the cause)"

# (5) The control process under its nanny: every exit is logged with its
# code and the process is started again after a fixed pause (a refusal of
# router_ctl.py names its cause on the line before). The nanny is killed
# when this script ends; until the container stops, a `sleep` it started
# may outlive it by at most one pause.
(
  while :; do
    rc=0
    python3 -I "$CTL" < /dev/null || rc=$?
    log "control process exited rc=$rc; restart in $CTL_RESTART s"
    sleep "$CTL_RESTART"
  done
) &
NANNY_PID=$!
trap 'kill "$NANNY_PID" 2> /dev/null || true' EXIT

# (6) mihomo in the background, waited on: its exit code is the exit code
# of this script and so of the container.
log "starting mihomo -d $RUN_DIR (the control process is under its nanny)"
mihomo -d "$RUN_DIR" &
MIHOMO_PID=$!
rc=0
wait "$MIHOMO_PID" || rc=$?
log "mihomo exited rc=$rc"
exit "$rc"
