#!/bin/bash
# P3V stand — image references of the panel stand by digest (test rigging).
#
# Prints the STAND_PA_*_IMAGE lines of env.stand for the images built on the
# node (scripts/vpn-build-images.sh and `docker build -f image/Dockerfile -t
# g9s-devbox:p2-local .`): `<name>@sha256:<digest>` — the repository digest
# the engine keeps for the image, or, for a locally built image without one,
# `<name>@<image id>` (RB-A2-03: immutable per-driver images without a
# registry; scenario S-M14-P1 records which form the panel accepted).
#
# usage (in the host shell of the node): tests/stand/p3v/panel/image-refs.sh [TAG]
#   TAG  tag of the six VPN images (default local); the devbox image is g9s-devbox:p2-local

set -u
D=${DOCKER:-sudo -n docker}
TAG=${1:-local}

ref() {   # ref <name:tag>: "<reference> <form>" — the digest reference and which form it is
    local out digests id
    out=$($D image inspect "$1" --format '{{json .RepoDigests}} {{.Id}}' 2>&1) \
        || { echo "# $1: not on the node ($out)" >&2; return 1; }
    digests=${out% *} id=${out##* }
    if [ "$digests" = "[]" ]; then
        echo "$1@$id image-id (no repository digest on the node)"
    else
        echo "${digests#*\"} repository-digest" | sed 's/".* / /'
    fi
}

line() {   # line <VARIABLE> <name:tag>
    local pair; pair=$(ref "$2") || return 1
    echo "# $2 — $(printf '%s' "$pair" | cut -d' ' -f2-)"
    echo "$1='$(printf '%s' "$pair" | cut -d' ' -f1)'"
}

line STAND_PA_DEVBOX_IMAGE g9s-devbox:p2-local
line STAND_PA_ROUTER_IMAGE "g9s-devbox-vpn-router:$TAG"
line STAND_PA_ROUTE_INIT_IMAGE "g9s-devbox-vpn-route-init:$TAG"
line STAND_PA_CORP1_IMAGE "g9s-devbox-vpn-dummy:$TAG"
line STAND_PA_CORP2_IMAGE "g9s-devbox-vpn-dummy:$TAG"
line STAND_PA_CORP3_IMAGE "g9s-devbox-vpn-dummy:$TAG"
line STAND_PA_CORPCRED_IMAGE "g9s-devbox-vpn-openvpn:$TAG"
