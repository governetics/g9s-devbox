# g9s-devbox VPN policy router image (phase P3V).
#
# Contract (D-004 (g), (д) with Amendments A-1 and A-7, review deltas
# RB-1, RB-2): the router is the single point of policy — mihomo TUN with
# the rules rendered from the profile manifests, fake-ip DNS on the transit
# address, FORWARD default-deny, escape of mihomo's own sockets by routing
# mark — and the single control point (stage A-2): router_ctl.py, the
# unprivileged process that carries the commands of the terminal to the
# sidecars. Everything the entrypoint needs at run time comes from the base
# image (python3, PyYAML, jsonschema, iproute2, nftables, tini, mihomo
# v1.19.34, vpnlib in /usr/local/lib/g9svpn); this Dockerfile adds ONLY the
# router's own files. The image is `cap_drop: [ALL]` + `NET_ADMIN`/
# `NET_BIND_SERVICE` in compose — never `privileged`; the sysctl
# net.ipv4.ip_forward=1 is set by compose at container creation (/proc/sys
# is read-only inside).
# Pinned by the base image; no package is installed here.
ARG BASE_IMAGE=g9s-devbox-vpn-base:local
FROM ${BASE_IMAGE}

COPY image/vpn/router/entrypoint.sh /usr/local/bin/router-entrypoint.sh
COPY image/vpn/router/router-healthcheck /usr/local/bin/router-healthcheck
COPY image/vpn/router/router_boot.py /usr/local/lib/g9svpn/router_boot.py
COPY image/vpn/router/router_ctl.py /usr/local/lib/g9svpn/router_ctl.py
COPY image/vpn/router/nft/00-forward-drop.nft /etc/g9s/nft/00-forward-drop.nft
COPY image/vpn/router/nft/10-router-full.nft /etc/g9s/nft/10-router-full.nft
RUN chmod 0755 /usr/local/bin/router-entrypoint.sh /usr/local/bin/router-healthcheck \
    && chmod 0644 /etc/g9s/nft/00-forward-drop.nft /etc/g9s/nft/10-router-full.nft

# Probes of 30-dataplane.md section 3; the start period covers the manifest
# validation and the first DNS answers (compose may override the timing).
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/router-healthcheck"]

# tini -g as PID 1 (signal reaping, process-group kill). The entrypoint
# starts the control process under its nanny, then mihomo, and exits with
# the exit code of mihomo; no CMD.
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/router-entrypoint.sh"]
