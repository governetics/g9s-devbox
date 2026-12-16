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
* ``gateway_from_event(event) -> str | None`` — the gateway the tunnel routes
  need, taken from the recorded hook event (a tap device needs one);
* ``link_setup(profile, event) -> list[tuple]`` — link commands the
  supervisor applies after ``connect`` (the hook never configures anything).
"""

__all__ = ["AdapterError", "REGISTRY", "get", "default_paths", "RUN", "WORK"]

import importlib

RUN = "/run/g9s-vpn"
WORK = RUN + "/work"

LIB = "/usr/local/lib/g9svpn/sidecar"


class AdapterError(Exception):
    """The driver cannot be started from this profile (loud, before start)."""


def default_paths():
    # Everything derived lives under the tmpfs work directory mounted by the
    # compose fragment; only the contract files stay beside it: the driver
    # inputs (read-only bind), the state file and the hook event file.
    return {
        "run": RUN,
        "driver_dir": RUN + "/driver",
        "work": WORK,
        "front_dir": WORK + "/front",
        "state": RUN + "/state.json",
        "driver_json": RUN + "/driver.json",
        "hook_log": WORK + "/hook.log",
        "dummy_ctl": WORK + "/dummy-ctl.sock",
        "resolv_conf": "/etc/resolv.conf",
        "hosts": "/etc/hosts",
        "hook": LIB + "/hook.py",
        "launch": LIB + "/cpyvpn_launch.py",
        "dummy_driver": LIB + "/dummy/dummy_driver.py",
        "python": "python3",
    }


REGISTRY = {"openvpn": "openvpn", "cpyvpn": "cpyvpn", "dummy": "dummy"}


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
