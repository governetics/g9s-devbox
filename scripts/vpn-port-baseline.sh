#!/bin/bash
# g9s-devbox listening-port baseline of the node (host, read-only).
#
#   vpn-port-baseline.sh snapshot --out FILE
#   vpn-port-baseline.sh compare --baseline FILE
#
# snapshot: the listening TCP/UDP sockets of the node as the set of
# (protocol, address, port) triples, one per line, sorted (LC_ALL=C):
#   ss -H -lntu   — without -p: process names would need root and say nothing
#                   about the published endpoints; which service a port belongs
#                   to is read from the compose publications, never guessed
#                   from this snapshot.
# compare: the same set right now against a baseline: SAME (exit 0), or
# DIFFERS (exit 1) followed by the difference — "+ <triple>" appeared,
# "- <triple>" gone. Taken before/after enable and after a new profile, a
# DIFFERS is the evidence that must be explained, never ignored.
#
# Nothing on the node is changed; the only write is the snapshot file named
# by --out. Exit codes: 0 SAME / snapshot written; 1 DIFFERS; 2 usage error;
# 3 ss failed or the baseline cannot be read.

set -uo pipefail

log()  { echo "vpn-port-baseline: $*"; }
err()  { echo "vpn-port-baseline: FATAL: $*" >&2; }
usage(){ err "usage: $0 snapshot --out <file> | compare --baseline <file>"; exit 2; }

MODE= OUT= BASELINE=
while [ $# -gt 0 ]; do
  case "$1" in
    snapshot|compare) [ -z "$MODE" ] || usage; MODE=$1; shift ;;
    --out)      [ $# -ge 2 ] || usage; OUT=$2; shift 2 ;;
    --baseline) [ $# -ge 2 ] || usage; BASELINE=$2; shift 2 ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done
command -v ss > /dev/null 2>&1 || { err "ss(1) not found; the listening sockets cannot be listed"; exit 3; }

current() { # the sorted triple set of this node on stdout; non-zero when ss fails
  local rc=0 out
  out=$(ss -H -lntu 2>&1) || rc=$?
  [ "$rc" -eq 0 ] || { err "ss -H -lntu failed (rc=$rc): $out"; return 3; }
  # Netid State Recv-Q Send-Q Local Peer [Process]: the local endpoint is the
  # last colon-separated field of column 5 (an IPv6 address keeps its brackets).
  printf '%s\n' "$out" | awk '
    $1 != "Netid" && NF >= 5 {
      local = $5; n = split(local, a, ":"); port = a[n];
      addr = substr(local, 1, length(local) - length(port) - 1);
      print $1, addr, port;
    }' | LC_ALL=C sort
}

case "$MODE" in
  snapshot)
    [ -n "$OUT" ] || usage
    # Written through a temporary file and renamed: a failed ss or write leaves
    # no half-made baseline behind.
    tmp=$(mktemp "$(dirname "$OUT")/.vpn-port-baseline.XXXXXX") || { err "cannot create a temporary file next to '$OUT'; the baseline is NOT recorded"; exit 3; }
    rc=0
    current > "$tmp" || rc=$?
    if [ "$rc" -ne 0 ]; then
      rm -f "$tmp"
      err "the snapshot '$OUT' is NOT recorded"
      exit "$rc"
    fi
    mv -f "$tmp" "$OUT" || { rm -f "$tmp"; err "cannot move the snapshot into place at '$OUT'"; exit 3; }
    log "snapshot: $(wc -l < "$OUT" | tr -d ' ') listening socket(s) written to $OUT"
    exit 0
    ;;
  compare)
    [ -n "$BASELINE" ] || usage
    [ -f "$BASELINE" ] || { err "baseline '$BASELINE' is missing"; exit 3; }
    base=$(LC_ALL=C sort "$BASELINE") || { err "cannot read the baseline '$BASELINE'"; exit 3; }
    now=$(current) || exit $?
    if [ "$now" = "$base" ]; then
      log "SAME"
      exit 0
    fi
    log "DIFFERS"
    while IFS= read -r line; do
      case "$line" in
        $'\t'*) log "+ ${line#$'\t'}" ;;
        *)      log "- $line" ;;
      esac
    done <<< "$(comm -3 <(printf '%s\n' "$base") <(printf '%s\n' "$now"))"
    exit 1
    ;;
  *) usage ;;
esac
