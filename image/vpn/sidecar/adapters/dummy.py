"""Dummy adapter (stand): a TUN device with local responders, no real tunnel.

Design B11: the addresses of the manifest (``dns.servers``, ``canary``) are
assigned to the dummy device; a DNS responder (UDP 53) answers the canary
name, an HTTP responder answers on the canary address and port. The driver
writes the same ``connect``/``disconnect`` events as the real drivers and is
driven by ``g9s-dummy-ctl connect|disconnect`` from the stand scenarios.
The supervisor cannot tell it from a real driver: same hook file, same
states, same canary.
"""

import json
import os


class Adapter:
    kind = "dummy"

    def tun(self, profile):
        return profile.tun

    def prepare(self, profile, paths):
        launch = {
            "profile": profile.id,
            "tun": profile.tun,
            "dns_servers": list(profile.dns_servers),
            "canary_host": profile.canary_host,
            "canary_port": profile.canary_port,
            "canary_name": profile.canary_name,
            "driver_json": paths["driver_json"],
            "hook_log": paths["hook_log"],
            "ctl": paths["dummy_ctl"],
            "auto_connect": True,
        }
        os.makedirs(paths["work"], exist_ok=True)
        launch_path = os.path.join(paths["work"], "dummy.json")
        fd = os.open(launch_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(launch, handle, sort_keys=True)
            handle.write("\n")
        return {"launch": launch_path}

    def argv(self, profile, paths):
        return [paths["python"], paths["dummy_driver"], "--launch", os.path.join(paths["work"], "dummy.json")]

    def env(self, profile):
        return {}

    def gateway_from_event(self, event):
        return None

    def link_setup(self, profile, event):
        return []  # the dummy driver configures its own device
