#!/usr/bin/env python3
"""Launcher of the cpyvpn driver: the process has no credential on its line.

RB-3 (00b-review-deltas.md): the kernel shows the arguments of ``execve`` in
``/proc/<pid>/cmdline`` — whatever a Python process later puts into
``sys.argv`` is not visible there. So this file is started as
``python3 …/cpyvpn_launch.py`` (no values), reads the login from the mounted
credential file, builds ``sys.argv`` in memory and calls the console entry
point of the driver in-process.

Pinned upstream facts (commit db5acf5, setup.cfg and cpyvpn/client.py):
``cp_client = cpyvpn.client:main``; ``main()`` parses ``sys.argv[1:]``
through ``argparse`` (``parse_args()`` without an argument) and returns
without exiting. Hence the in-process call is possible; the launcher exits
non-zero when the driver raises (an authentication failure does: an
exception, then the process ends — the supervisor restarts, nobody re-tries
on their own, L-007).

What leaves no trace anywhere: the login is read here, used for one list and
dropped; nothing is logged, printed or written. The launcher itself only
prints the class name of a driver failure.

Bootstrap proxy: when ``launch.json`` carries ``http_proxy`` (the router's
bootstrap listener, written by the adapter), the launcher sets
``http_proxy``/``HTTP_PROXY``, ``https_proxy``/``HTTPS_PROXY`` and
``no_proxy``/``NO_PROXY`` before the driver's entry point runs — the
driver's own requests go through the router's common rules, the gateway
stays direct. The values are addresses and a host name, not secrets.
"""

import importlib
import json
import os
import sys

LAUNCH_PATH = "/run/g9s-vpn/work/launch.json"


def set_proxy_env(launch):
    """Export the proxy variables of ``launch`` when it carries
    ``http_proxy`` (both cases of every name); no-op otherwise."""
    proxy = launch.get("http_proxy")
    if not proxy:
        return
    no_proxy = launch.get("no_proxy", "")
    for name, value in (("http_proxy", proxy), ("https_proxy", proxy), ("no_proxy", no_proxy)):
        os.environ[name] = value
        os.environ[name.upper()] = value


def build_argv(launch, login):
    """``sys.argv`` of the driver: the login is an element of this in-memory
    list only; the password is a command that reads a file (a path, no value)."""
    server = "%s:%d" % (launch["host"], int(launch["port"]))
    return ["cp_client", server,
            "-u", login,
            "--passwd-script", "cat " + launch["pass_path"],
            "-s", launch["hook"],
            "-i", launch["tun"],
            "--loglevel", launch.get("loglevel", "INFO")]


def read_login(cred_path):
    with open(cred_path, "rb") as handle:
        first = handle.read().split(b"\n")[0]
    login = first.decode("utf-8")
    if not login:
        raise SystemExit("cpyvpn-launch: empty login line")
    return login


def resolve(spec):
    module_name, _, attribute = spec.partition(":")
    module = importlib.import_module(module_name)
    return getattr(module, attribute)


def main(argv):
    launch_path = argv[1] if len(argv) > 1 else LAUNCH_PATH
    with open(launch_path, "r", encoding="utf-8") as handle:
        launch = json.load(handle)
    sys.argv = build_argv(launch, read_login(launch["cred_path"]))
    set_proxy_env(launch)
    try:
        resolve(launch["entry"])()
    except KeyboardInterrupt:
        pass
    except Exception as exc:  # the message may echo server data: class only
        sys.stderr.write("cpyvpn-launch: driver exited with %s\n" % type(exc).__name__)
        return 1
    finally:
        sys.argv = [sys.argv[0]]
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
