"""cpyvpn adapter: the process is ``cpyvpn_launch.py``, values stay in-process.

RB-3: the command line of the driver process carries no credential value.
The launcher (same directory) reads the login from the mounted credential
file, builds ``sys.argv`` in memory and calls the console entry point of the
driver package in-process. The password goes the wrapper's way: a tmpfs file
``0600`` named in ``--passwd-script 'cat …'`` — a path, not a value — which
the supervisor removes when it exits.

Pinned upstream facts (commit db5acf5): the console entry point is
``cpyvpn.client:main`` (setup.cfg); ``main()`` calls ``parser.parse_args()``
without an argument, i.e. it reads ``sys.argv[1:]``, and returns without
``sys.exit``; ``-u`` suppresses the login prompt, a password from
``--passwd-script`` suppresses the password prompt, so only the one-time
code is asked interactively (L-007: by a human through the host helper).
"""

import json
import os
import stat

from adapters import AdapterError
from vpnlib import check_auth_format


class Adapter:
    kind = "cpyvpn"

    def tun(self, profile):
        return profile.tun

    def prepare(self, profile, paths):
        cred_path = os.path.join(paths["driver_dir"], profile.credentials["auth"])
        with open(cred_path, "rb") as handle:
            data = handle.read()
        if not check_auth_format(data):
            raise AdapterError("credential file is not two non-empty lines")
        lines = data.split(b"\n")
        password = lines[1]
        work = paths["work"]
        os.makedirs(work, exist_ok=True)
        pass_path = os.path.join(work, "pass")
        fd = os.open(pass_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb") as handle:
            handle.write(password + b"\n")
        launch = {
            "entry": "cpyvpn.client:main",
            "cred_path": cred_path,
            "host": profile.endpoint.host,
            "port": profile.endpoint.port,
            "tun": profile.tun,
            "hook": paths["hook"],
            "pass_path": pass_path,
            "loglevel": "INFO",
        }
        launch_path = os.path.join(work, "launch.json")
        _write_json(launch_path, launch)
        return {"pass": pass_path, "launch": launch_path}

    def argv(self, profile, paths):
        return [paths["python"], paths["launch"]]

    def env(self, profile):
        return {}

    def gateway_from_event(self, event):
        return None  # a point-to-point tun carries routes without a gateway

    def link_setup(self, profile, event):
        # The driver with a hook does not configure its device; the supervisor
        # does it from the recorded event (address and mask the gateway sent).
        ip = event.get("ip") or {}
        commands = [("link-up", profile.tun)]
        local = ip.get("local") or ""
        if local:
            masklen = int(ip.get("masklen") or 0) or 32
            commands.append(("addr", "%s/%d" % (local, masklen), profile.tun))
        return commands


def _write_json(path, document):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle, sort_keys=True)
        handle.write("\n")
