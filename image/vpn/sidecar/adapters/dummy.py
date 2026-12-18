"""Dummy adapter (stand): a TUN device with local responders, no real tunnel.

Design B11: the addresses of the manifest (``dns.servers``, ``canary``) are
assigned to the dummy device; a DNS responder (UDP 53) answers the canary
name, an HTTP responder answers on the canary address and port. The driver
writes the same ``connect``/``disconnect`` events as the real drivers and is
driven by ``g9s-dummy-ctl`` from the stand scenarios.
The supervisor cannot tell it from a real driver: same hook file, same
states, same canary.

With ``otp: true`` (B-A2-16, the stand's OTP profile) the driver behaves like
the pinned one-time-password driver (design 61-control-plane.md section 5):
started on ``connect`` it does not connect by itself — it asks for the code
on its terminal with the same prompt text, reads it, and only then connects;
the stand modes (``g9s-dummy-ctl mode|prompt-delay|pre-prompt|flush-input|
expire``) live in a file of the work directory, because the driver is not
running while the profile waits for the command.
"""

import json
import os

from adapters import SESSION_TERM

OTP_PROMPT = rb"(?:^|[\r\n])Your input: $"  # the text of the pinned driver
PROMPT_TIMEOUT = 60
OTP_SEND_DELAY = 0.2


class Adapter:
    kind = "dummy"

    otp_prompt = OTP_PROMPT
    # The pre-prompt text is chosen by the scenario (``g9s-dummy-ctl
    # pre-prompt <text>``), so only the generic rule applies; a text ending
    # like a request for input ends the attempt before the code.
    otp_pre_prompts = ()
    prompt_timeout = PROMPT_TIMEOUT
    otp_send_delay = OTP_SEND_DELAY
    # The driver prints the session term the way the pinned real one does
    # (``report_session_term``): the shared pattern of the package, so the
    # stand's OTP profile carries the term in its state like a real one.
    session_term = SESSION_TERM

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
            "mode_file": paths["dummy_mode"],
            "otp": bool(profile.otp),
            "auto_connect": not profile.otp,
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

    def gateway_from_event(self, event, profile=None):
        return None

    def link_setup(self, profile, event):
        return []  # the dummy driver configures its own device
