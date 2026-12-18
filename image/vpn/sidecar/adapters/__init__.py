"""Driver adapters of the VPN sidecar (design 40-controlplane.md section 7).

An adapter is an adapter and nothing more (Amendment A-1): it builds the
driver's command line and its derived files from the validated profile. It
takes no decision about the network — routes, DNS, addresses, the front and
the canary belong to the supervisor.

Interface (``profile`` is a validated ``vpnlib.Profile``; ``paths`` maps the
names below to directories/files, so tests can point them at a temp dir):

* ``argv(profile, paths) -> list[str]`` — the process to run; no credential
  value ever appears in it (RB-3);
* ``env(profile) -> dict`` — extra environment of the driver process;
* ``prepare(profile, paths) -> dict`` — derived files in the tmpfs work dir
  (``WORK``), returns ``{name: path}``;
* ``gateway_from_event(event, profile=None) -> str | None`` — the gateway the
  tunnel routes need: the recorded hook event value, or the manifest's
  ``driver.openvpn.gateway`` when the event carries none (``--route-noexec``
  keeps ``route_vpn_gateway`` from the ``up`` scenario); a tap device needs one;
* ``link_setup(profile, event) -> list[tuple]`` — link commands the
  supervisor applies after ``connect`` (the hook never configures anything).

The one-time code (design 61-control-plane.md section 5, RB-A2-05) — how the
driver asks for it, declared by the adapter so the supervisor's PTY driver
(``pty_driver.py``) writes the code only after the prompt of the pinned
driver commit:

* ``otp_prompt`` — a ``bytes`` regular expression matched against the
  unfinished tail of the driver's output, or ``None`` when the driver
  declares no prompt (the fixed-delay mode: the code is written
  ``otp_send_delay`` after the driver start — stand mechanics only);
* ``otp_pre_prompts`` — ``[(bytes-regex, label), ...]`` of the requests for
  input the driver is known to make **before** the one-time code (realm
  selection, keyfob PIN): met before the prompt, they end the attempt as
  ``unexpected-prompt`` with the label in the reason line — the code is
  never sent, nothing is answered on the operator's behalf;
* ``prompt_timeout`` — seconds the prompt may take (at most the manifest's
  ``connect_timeout``), then ``prompt-timeout``;
* ``otp_send_delay`` — seconds between the prompt and the write.
* ``session_term`` — a ``bytes`` regular expression of the driver's line
  about the session expiry (B-011), or nothing when the driver prints no
  such line. The match of a whole line of the driver's output is parsed by
  ``parse_session_term`` below; the supervisor keeps the term in the
  profile's state and the ``status`` object carries it as the optional
  ``session`` field.

An adapter without these attributes gets the defaults of ``otp_settings``.
"""

__all__ = ["AdapterError", "REGISTRY", "get", "default_paths", "otp_settings",
           "parse_session_term", "SESSION_TERM",
           "RUN", "WORK", "DEFAULT_PROMPT_TIMEOUT", "DEFAULT_SEND_DELAY", "UNKNOWN_PROMPT"]

import importlib
import math
import re

RUN = "/run/g9s-vpn"
WORK = RUN + "/work"

LIB = "/usr/local/lib/g9svpn/sidecar"

DEFAULT_PROMPT_TIMEOUT = 60
DEFAULT_SEND_DELAY = 0.2
# A tail of the driver's output that ends like a request for input and is
# neither the declared prompt nor a known preceding one (the server's
# caption of the password field varies, so the adapter cannot list it):
# the password substitution is not working — the attempt ends before the code.
UNKNOWN_PROMPT = (rb":[ ]?$", "password-prompt")
# The session term the drivers report right after their connect event
# (B-011): one pattern for every driver that prints the line — the pinned
# cpyvpn (client.py, SNXHandler.hello_reply, lines 144-146) and the stand's
# dummy, which prints the same line the same way. A substring, not anchored
# to the start of the line: the real journal has no prefix, another logger
# path may. The moment is UTC (the clock of the sidecar image, measured),
# the duration is hours with one decimal (a step of six minutes: exact
# seconds are not recoverable from the line).
SESSION_TERM = rb"Session will expire around (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\. Duration is ([0-9.]+) hour"


class AdapterError(Exception):
    """The driver cannot be started from this profile (loud, before start)."""


def default_paths():
    # Everything derived lives under the tmpfs work directory mounted by the
    # compose fragment; only the contract files stay beside it: the driver
    # inputs (the read-only bind of the standalone delivery, or the directory
    # materialised from the panel files — the supervisor decides and points
    # "driver_dir" at the one in use), the state file and the hook event file.
    return {
        "run": RUN,
        "driver_dir": RUN + "/driver",
        "materialized_dir": WORK + "/driver",
        "panel_dir": "/etc/g9s/files",
        "work": WORK,
        "front_dir": WORK + "/front",
        "state": RUN + "/state.json",
        "driver_json": RUN + "/driver.json",
        "hook_log": WORK + "/hook.log",
        "dummy_ctl": WORK + "/dummy-ctl.sock",
        "dummy_mode": WORK + "/dummy-mode.json",
        "last_exit": "/var/lib/g9s-vpn/last-exit.json",
        "resolv_conf": "/etc/resolv.conf",
        "hosts": "/etc/hosts",
        "hook": LIB + "/hook.py",
        "launch": LIB + "/cpyvpn_launch.py",
        "dummy_driver": LIB + "/dummy/dummy_driver.py",
        "python": "python3",
    }


def otp_settings(adapter):
    """The OTP declarations of ``adapter`` with the defaults filled in:
    ``{"otp_prompt", "otp_pre_prompts", "prompt_timeout", "otp_send_delay",
    "fixed_delay"}`` — ``fixed_delay`` is True for an adapter without a
    declared prompt (the code goes out after ``otp_send_delay`` from the
    driver start)."""
    prompt = getattr(adapter, "otp_prompt", None)
    return {
        "otp_prompt": prompt,
        "otp_pre_prompts": tuple(getattr(adapter, "otp_pre_prompts", ())),
        "prompt_timeout": float(getattr(adapter, "prompt_timeout", DEFAULT_PROMPT_TIMEOUT)),
        "otp_send_delay": float(getattr(adapter, "otp_send_delay", DEFAULT_SEND_DELAY)),
        "fixed_delay": prompt is None,
    }


REGISTRY = {"openvpn": "openvpn", "cpyvpn": "cpyvpn", "dummy": "dummy"}


def parse_session_term(adapter, line):
    """The session term declared by ``adapter`` in a whole line of the
    driver's output (``bytes``), or ``None`` — when the adapter declares no
    ``session_term`` or the line does not match. ``{"expires_at":
    "YYYY-MM-DDTHH:MM:SSZ", "duration_s": <seconds>}``: the moment is UTC
    (the clock of the sidecar image), the duration is the hours of the line
    rounded to seconds (the line's step is 0.1 hour — within ±3 minutes,
    B-011)."""
    pattern = getattr(adapter, "session_term", None)
    if not pattern:
        return None
    match = re.search(pattern, line) if isinstance(line, bytes) else None
    if match is None:
        return None
    try:
        hours = float(match.group(2))
    except ValueError:
        return None
    # Any unreasonable term is no term (B-011): not finite (the pattern's
    # ``[0-9.]+`` admits a digit run long enough for ``float`` to give
    # ``inf``, whose round raises OverflowError — an exception here would
    # stop the reader thread that feeds the code), negative, or beyond ten
    # years.
    if not math.isfinite(hours) or hours < 0 or hours > 10 * 365 * 24:
        return None
    try:
        return {"expires_at": match.group(1).decode("ascii").replace(" ", "T") + "Z",
                "duration_s": int(round(hours * 3600.0))}
    except (ValueError, OverflowError):
        return None


def get(kind):
    """The adapter class for ``driver.kind``, loaded lazily by name: every
    image carries only its own adapter (the dummy driver is a stand image).
    ``AdapterError`` for an unknown kind and for a kind whose adapter is not
    in this image — both before anything is started."""
    if kind not in REGISTRY:
        raise AdapterError("unknown driver kind %r" % kind)
    try:
        module = importlib.import_module("." + REGISTRY[kind], __name__)
    except ImportError as exc:
        raise AdapterError("driver kind %r is not in this image: %s" % (kind, exc))
    return module.Adapter
