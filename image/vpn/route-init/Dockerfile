# g9s-devbox route-init image: the default route, the SSH return path and
# the readiness record of the devbox network namespace, kept by a permanent
# service (D-004 (b), (c), (e); Amendment A-5).
#
# Only this package's two files are added on top of the shared base image
# (python3, iproute2, nftables, tini are installed there). The base comes
# in through the BASE_IMAGE build argument: the local tag for the stand, the
# base tag of the same release run in CI. The image adds no package and no
# other binary. tini -g is PID 1; the
# entrypoint execs the service with the isolated interpreter. The command
# is the compose `command:` of the service (keep | enable | disable |
# status | readback); there is no default CMD on purpose: the image never
# decides.

ARG BASE_IMAGE=g9s-devbox-vpn-base:local
FROM ${BASE_IMAGE}

COPY image/vpn/route-init/route_init.py /usr/local/lib/g9svpn/route_init.py
COPY image/vpn/route-init/entrypoint.sh /usr/local/bin/route-init-entrypoint.sh
RUN chmod 0755 /usr/local/bin/route-init-entrypoint.sh \
    && chmod 0644 /usr/local/lib/g9svpn/route_init.py

ENTRYPOINT ["tini", "-g", "--", "/usr/local/bin/route-init-entrypoint.sh"]
