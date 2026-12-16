#!/bin/sh
# g9s-devbox route-init entrypoint: exec the one-shot with the isolated
# interpreter (no user site, no PYTHON* variables, no script directory on
# sys.path). The command (enable | disable | status | readback) comes from
# the compose `command:` of the service; nothing is decided here.
set -eu

exec python3 -I /usr/local/lib/g9svpn/route_init.py "$@"
