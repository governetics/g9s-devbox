"""Routing and interface facts of the sidecar (iproute2 text in, data out).

Every function that touches the system goes through ``run`` (a
``subprocess.run``-like callable), so the pure parsers are testable where
``ip`` does not exist. Facts:

* interface names are never assumed: the proxy and egress interfaces are the
  ones holding the container's addresses of those subnets (RB-4);
* routes through the tunnel come from the manifest only (RB-5): split —
  exactly ``routes.cidrs``; ``tunnel_all_allowed`` — ``default``. Kernel-owned
  routes of the interface itself (its connected route, ``proto kernel``) are
  not "routes through the tunnel" and are ignored by the readback; a manifest
  route on a point-to-point device is ``scope link`` too and is kept;
* the endpoint pinhole (``/32`` via the egress gateway) is installed at init,
  before anything can route the default into the tunnel.
"""

import ipaddress

__all__ = ["parse_addr_show", "iface_of_addr", "iface_in_subnet", "parse_default", "parse_defaults",
           "global_routes", "expected_routes", "route_commands", "pinhole_command",
           "addr_show", "device_exists", "default_route", "default_routes", "routes_through", "ip_route_replace"]


def parse_addr_show(text):
    """``ip -o -4 addr show`` output -> ``{address: interface}``."""
    table = {}
    for line in text.splitlines():
        fields = line.split()
        try:
            index = fields.index("inet")
        except ValueError:
            continue
        if index + 1 >= len(fields) or index == 0:
            continue
        address = fields[index + 1].split("/")[0]
        try:
            table[ipaddress.IPv4Address(address)] = fields[1]
        except ValueError:
            continue
    return table


def iface_of_addr(address, table):
    return table.get(ipaddress.IPv4Address(address))


def iface_in_subnet(subnet, table):
    """The interface holding the first address inside ``subnet`` (CIDR)."""
    network = ipaddress.ip_network(subnet)
    for address, interface in sorted(table.items()):
        if address in network:
            return interface
    return None


def parse_default(text):
    """First ``default via <gw> dev <dev>`` line -> ``(gw or None, dev)``."""
    defaults = parse_defaults(text)
    return defaults[0] if defaults else (None, None)


def parse_defaults(text):
    """Every default route line -> ``[(gw or None, dev), ...]``."""
    found = []
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] != "default":
            continue
        gateway = None
        device = None
        if len(fields) >= 3 and fields[1] == "via":
            gateway = fields[2]
        if "dev" in fields:
            device = fields[fields.index("dev") + 1]
        found.append((gateway, device))
    return found


def _kernel_owned(fields):
    """True when the route line carries the adjacent pair ``proto kernel`` —
    the kernel's own mark (the connected route of an interface address). The
    bare word ``kernel`` elsewhere is data: a device may legally be named
    ``kernel`` (``10.251.0.0/24 dev kernel scope link`` is a manifest route)."""
    for index in range(len(fields) - 1):
        if fields[index] == "proto" and fields[index + 1] == "kernel":
            return True
    return False


def global_routes(text):
    """``ip -4 -o route show dev <tun>`` -> set of destination prefixes of the
    routes that forward traffic. Only kernel-owned routes are excluded — the
    ones the kernel marks itself: ``proto kernel`` (the connected route of the
    interface's own address), ``local`` and ``broadcast``. ``scope link`` is
    not a kernel mark: a manifest route installed as ``<cidr> dev <tun>``
    without a gateway (a point-to-point tun) is ``scope link`` as well, and
    it must stay in the comparison (the real output of iproute2 6.15.0:
    ``10.251.0.0/24 scope link``)."""
    routes = set()
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] in ("local", "broadcast") or _kernel_owned(fields):
            continue
        dst = fields[0]
        if dst == "default":
            routes.add("0.0.0.0/0")
        else:
            try:
                routes.add(str(ipaddress.ip_network(dst)))
            except ValueError:
                routes.add(dst)  # an unusual line is a difference, not noise
    return routes


def expected_routes(profile):
    if profile.tunnel_all_allowed:
        return {"0.0.0.0/0"}
    return set(profile.route_cidrs)


def route_commands(profile, tun, gateway=None):
    """``ip route replace`` argument lists that make the tunnel carry exactly
    the manifest's routes. A broadcast device (tap) needs a gateway; without
    one the route is still installed (``dev`` only) and the readback stands,
    while the canary reports the unreachable tunnel."""
    commands = []
    targets = ["default"] if profile.tunnel_all_allowed else list(profile.route_cidrs)
    for target in targets:
        args = [target, "dev", tun]
        if gateway:
            args += ["via", gateway]
        commands.append(args)
    return commands


def pinhole_command(profile, gateway, egress_if):
    args = [profile.endpoint.addr + "/32"]
    if gateway:
        args += ["via", gateway]
    args += ["dev", egress_if]
    return args


# ---- system side (all through ``run``) ------------------------------------

def addr_show(run):
    return run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=True).stdout


def device_exists(run, name):
    return run(["ip", "link", "show", "dev", name], capture_output=True, text=True).returncode == 0


def default_route(run):
    return parse_default(default_routes(run))


def default_routes(run):
    return run(["ip", "-4", "-o", "route", "show", "default"],
               capture_output=True, text=True, check=True).stdout


def routes_through(run, tun):
    return global_routes(run(["ip", "-4", "-o", "route", "show", "dev", tun],
                             capture_output=True, text=True, check=True).stdout)


def ip_route_replace(run, args):
    result = run(["ip", "route", "replace"] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("ip route replace %s: %s" % (" ".join(args), (result.stderr or "").strip()))
