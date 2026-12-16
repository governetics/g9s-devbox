#!/usr/bin/env python3
"""Driver hook: records the driver's event and returns 0 — nothing else.

Design: 40-controlplane.md section 5 (B10). The hook never configures the
network: no routes, no DNS, no address. It normalises the environment of the
two driver families into one JSON event and writes it to
``/run/g9s-vpn/driver.json`` (atomic replace); the supervisor reads it and
takes every decision. A hook failure must not tear the tunnel down: every
error is appended to ``/run/g9s-vpn/work/hook.log`` (the tmpfs work directory) and the exit code is still 0.
The absence of the event is then the visible failure (the supervisor stays in
``connecting`` and says so).

Standard library only and no ``vpnlib`` import on purpose: the cpyvpn driver
runs this file with a stripped environment (no ``PYTHONPATH``).

Recognised environments:
* OpenVPN ``--up``/``--down``: ``script_type``, ``dev``, ``route_vpn_gateway``,
  ``ifconfig_*``, ``foreign_option_*``; arguments ``dev mtu 0 local remote``.
* cpyvpn ``-s``: ``reason=pre-init|connect|disconnect``, ``TUNDEV``,
  ``INTERNAL_IP4_*``, ``VPNGATEWAY``, ``CISCO_SPLIT_INC*``.
"""

import datetime
import json
import os
import re
import sys

RUN_DIR = os.environ.get("G9S_VPN_RUN_DIR", "/run/g9s-vpn")
EVENT_PATH = os.path.join(RUN_DIR, "driver.json")
LOG_PATH = os.path.join(RUN_DIR, "work", "hook.log")

_FOREIGN_RE = re.compile(r"^foreign_option_(\d+)$")
_SPLIT_RE = re.compile(r"^CISCO_SPLIT_INC_(\d+)_(ADDR|MASK|MASKLEN)$")


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def log(line):
    try:
        os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
        fd = os.open(LOG_PATH, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, ("%s %s\n" % (_now(), line)).encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass  # nowhere to report; the missing event is the report


def normalise(environ, args):
    """One event dict from the hook environment; ``event`` is ``connect``,
    ``disconnect``, ``pre-init`` or ``unknown``."""
    env = dict(environ)
    event = {"schema": 1, "at": _now(), "pid": os.getpid(), "args": [str(a) for a in args]}
    if "script_type" in env:
        event["driver"] = "openvpn"
        event["reason"] = env.get("script_type", "")
        event["event"] = {"up": "connect", "down": "disconnect"}.get(event["reason"], "unknown")
        event["tun"] = env.get("dev") or (args[0] if args else "")
        event["stage"] = args[5] if len(args) > 5 else ""
        tap = env.get("dev_type") == "tap"
        # tap: dev mtu 0 local netmask [init|restart]; tun: dev mtu 0 local remote [init|restart]
        netmask = env.get("ifconfig_netmask") or (args[4] if tap and len(args) > 4 else "")
        remote = env.get("ifconfig_remote") or ("" if tap else (args[4] if len(args) > 4 else ""))
        event["ip"] = {
            "local": env.get("ifconfig_local") or (args[3] if len(args) > 3 else ""),
            "remote": remote,
            "netmask": netmask,
            "masklen": _masklen(netmask),
            "gateway": env.get("route_vpn_gateway") or "",
            "mtu": env.get("mtu") or (args[1] if len(args) > 1 else ""),
        }
        options = []
        for key in sorted(env, key=lambda k: int(_FOREIGN_RE.match(k).group(1)) if _FOREIGN_RE.match(k) else 0):
            match = _FOREIGN_RE.match(key)
            if match:
                options.append(env[key])
        event["foreign_options"] = options
        event["dns"] = []
        event["domain"] = ""
        event["split"] = []
    else:
        event["driver"] = "cpyvpn"
        event["reason"] = env.get("reason", "")
        event["event"] = env.get("reason", "unknown") or "unknown"
        if event["event"] not in ("connect", "disconnect", "pre-init"):
            event["event"] = "unknown"
        event["tun"] = env.get("TUNDEV", "")
        event["stage"] = ""
        netmask = env.get("INTERNAL_IP4_NETMASK", "")
        event["ip"] = {
            "local": env.get("INTERNAL_IP4_ADDRESS", ""),
            "remote": "",
            "netmask": netmask,
            "masklen": int(env.get("INTERNAL_IP4_NETMASKLEN") or _masklen(netmask) or 0),
            "gateway": env.get("VPNGATEWAY", ""),
            "mtu": env.get("INTERNAL_IP4_MTU", ""),
        }
        event["foreign_options"] = []
        event["dns"] = env.get("INTERNAL_IP4_DNS", "").split()
        event["domain"] = env.get("CISCO_DEF_DOMAIN", "")
        split = {}
        for key, value in env.items():
            match = _SPLIT_RE.match(key)
            if match:
                split.setdefault(int(match.group(1)), {})[match.group(2).lower()] = value
        event["split"] = [split.get(index, {}) for index in range(int(env.get("CISCO_SPLIT_INC", "0") or 0))]
    return event


def _masklen(netmask):
    try:
        packed = bytes(int(part) for part in netmask.split("."))
        return bin(int.from_bytes(packed, "big")).count("1") if len(packed) == 4 else 0
    except (ValueError, AttributeError):
        return 0


def write_event(event):
    os.makedirs(os.path.dirname(EVENT_PATH) or ".", exist_ok=True)
    tmp = "%s.tmp.%d" % (EVENT_PATH, os.getpid())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(event, handle, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, EVENT_PATH)


def main(argv):
    try:
        event = normalise(os.environ, argv[1:])
        write_event(event)
        log("event=%s driver=%s tun=%s" % (event["event"], event["driver"], event["tun"]))
    except Exception as exc:  # the hook must never fail the driver
        log("ERROR %r" % (exc,))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
