# g9s-devbox VPN base image: the shared layer of the six VPN images (phase
# P3V). Built from the repository root:
#   scripts/vpn-build-images.sh  (local stand)  |  .github/workflows/release-image.yml (release)
#
# Contract (D-004, work package F): the pinned Alpine 3.22 base by the
# multi-arch INDEX digest, exact apk pins measured on that digest (the
# build fails when a pin is gone — the package-pin convention of
# image/Dockerfile), the mihomo binary of exactly v1.19.34 copied from
# the upstream image pinned by its index digest, the shared library
# vpnlib with the manifest schema beside it (PYTHONPATH is set here), and
# tini reachable at both paths the images use: /sbin/tini from the
# package, /usr/bin/tini by a symlink for the router's ENTRYPOINT.
# The images add ONLY their own files on top of this one: the router
# (mihomo TUN, DNS, nftables policy), route-init, and the VPN sidecars
# whose front is the same mihomo binary in `direct` mode.
# No package beyond the six below: every script of the images is
# /bin/sh (busybox ash) or python3, and the certificate bundle of the
# Alpine base (ca-certificates-bundle) is what the drivers verify TLS
# with. The images run `cap_drop: [ALL]` plus the capabilities of their
# compose service — never `privileged` (D-004 (ж)).
# Build context: the repository root; .dockerignore keeps deploy/ out and
# re-includes exactly deploy/vpn/manifest-v1.schema.json.

# The binary source. The upstream image is Alpine-based and carries ONE
# static executable at /mihomo (measured: `ldd` reports "Not a valid
# dynamic program", so nothing else of that image is needed). The linux/
# amd64 child manifest of the index is
# sha256:faa8b18e340f1bf6313384011bed104b0d18426ebcf10105ef2841de60697b9e.
FROM metacubex/mihomo:v1.19.34@sha256:4c2495d705f152897a58eac410350f243835fd01ce2fe44949a571faa824d532 AS mihomo

# FROM pins the multi-arch INDEX digest of alpine:3.22 (49340b34...; release
# 3.22.8); its linux/amd64 child manifest is
# sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63
# (measured). A tag move cannot change which manifest list this build
# starts from.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

# Exact pins measured on this exact digest (apk candidates of the 3.22
# repositories): the run time of the library (python3 with the same
# PyYAML and jsonschema versions as deploy/vpn/requirements.txt), the
# network tools of the router, route-init and the sidecars (iproute2,
# nftables 1.1.3 with `destroy table`), and tini as PID 1 of every image.
# apk fails the build when any pin is gone. The dependencies of these
# packages are resolved by apk; they are not pinned one by one.
RUN apk add --no-cache \
        python3=3.12.16-r0 \
        py3-yaml=6.0.2-r0 \
        py3-jsonschema=4.23.0-r0 \
        iproute2=6.15.0-r0 \
        nftables=1.1.3-r0 \
        tini=0.19.0-r3 \
    && ln -s /sbin/tini /usr/bin/tini

# The router and the sidecar fronts run the same binary; the version is
# checked by the smoke of the build script (exactly v1.19.34).
COPY --from=mihomo /mihomo /usr/local/bin/mihomo

# The shared library and the manifest schema it reads inside an image
# (vpnlib.manifest looks beside the package directory). The schema file
# is the only path of deploy/ that enters a build context.
COPY image/vpn/vpnlib /usr/local/lib/g9svpn/vpnlib
COPY deploy/vpn/manifest-v1.schema.json /usr/local/lib/g9svpn/manifest-v1.schema.json

# `import vpnlib` works in every image; route-init ignores it on purpose
# (`python3 -I`, standard library only).
ENV PYTHONPATH=/usr/local/lib/g9svpn

# No ENTRYPOINT and no CMD here: each image names its own (tini -g as PID 1
# and the image's entrypoint).
