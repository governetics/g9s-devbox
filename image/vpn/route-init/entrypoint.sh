#!/bin/sh
# g9s-devbox route-init entrypoint: exec the service with the isolated
# interpreter (no user site, no PYTHON* variables, no script directory on
# sys.path). The command (keep | enable | disable | status | readback) comes
# from the compose `command:` of the service or from the caller of a one-off
# container (status, readback); nothing is decided here.
set -eu

exec python3 -I /usr/local/lib/g9svpn/route_init.py "$@"
