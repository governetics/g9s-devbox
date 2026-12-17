#!/usr/bin/env python3
"""A1 — manifest library, validator CLI and runner conventions.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — the schema file (every object closed, every constraint
   mapped to a named code), the four example profiles and the pins file.
2. MUTATION SELF-TESTS — every negative probe and every checker must go red
   on a deliberately broken copy of the real file or of the library; the
   summary line prints how many controls executed and how many rejected.
3. BEHAVIORAL — StrictLoader on the YAML corpus and on every forbidden
   construct; the validator on the active set and the examples; one negative
   per V-code with the code asserted in the message; V028 in both directions;
   descriptors; check_auth_format; the CLI exit codes and the non-leak of a
   credential into any output; the public-hygiene pin over deploy/vpn/** and
   tests/fixtures/p3v/a1/**.

Stage A-2 additions (the control plane): the constant CONTROL_PORT, rule V043
(a canary pair must not be the control endpoint of its profile), rule V044
(the listener port must not be the control port) and rule V151 admitting
``otp: true`` on the dummy driver — negatives, positives, the CLI line, and
one behavior mutation per side of each rule.

V140 (descriptor drift) is produced by the containers at start, not by this
library, and is proven by the packages that run there. The positive path of
the bundle checks (owner root:root) needs euid 0: anywhere else it reports
NOT PROVEN, never green. Needs PyYAML and jsonschema: without them the module
reports NOT PROVEN with the reason instead of failing on import.
"""

import ast
import dataclasses
import hashlib
import importlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, run, read, read_bytes, write_text,
                      write_bytes, temp_dir, REPO_ROOT, DEPLOY_VPN, DEPLOY_PROFILES,
                      DEPLOY_EXAMPLES, SCHEMA_PATH, REQUIREMENTS_PATH, VALIDATE_PY, FIXTURES,
                      PYTHON, TESTS_DIR)

MODULE = "a1_manifest"
FIX_A1 = os.path.join(FIXTURES, "a1")
FIX_YAML = os.path.join(FIX_A1, "yaml")
ALL_V_CODES = [
    "V001", "V002", "V003", "V004", "V005", "V010", "V011", "V020", "V021", "V022", "V023",
    "V024", "V025", "V026", "V027", "V028", "V030", "V031", "V032", "V040", "V041", "V043",
    "V044", "V050", "V051", "V052", "V053", "V054", "V055", "V060", "V061", "V062", "V070",
    "V071", "V072", "V080", "V081", "V082", "V090", "V100", "V101", "V110", "V120", "V121",
    "V122", "V123", "V130", "V131", "V150", "V151", "V152", "V153", "V154", "V170",
]
# Produced at container start by the packages that run there, not by A1.
NOT_PRODUCED_BY_A1 = {"V140": "descriptor drift is checked by router/sidecar at start"}
# Every code of the rule table of the design (10-manifest.md section 4), plus
# V043 and V044 of the stage A-2 design (60-overview-a2.md B-A2-02): the
# control endpoint is shared with nobody — not with the canary pair (V043),
# not with the listener port (V044).
DESIGN_CODES = [
    "V001", "V002", "V003", "V004", "V005", "V010", "V011", "V020", "V021", "V022", "V023",
    "V024", "V025", "V026", "V027", "V028", "V030", "V031", "V032", "V040", "V041", "V043",
    "V044", "V050", "V051", "V052", "V053", "V054", "V055", "V060", "V061", "V062", "V070",
    "V071", "V072", "V080", "V081", "V082", "V090", "V100", "V101", "V110", "V120", "V121",
    "V122", "V123", "V130", "V131", "V140", "V150", "V151", "V152", "V153", "V154", "V170",
]

# Two valid profiles of the test corpus (placeholders only: *.example names,
# RFC 5737 and private documentation ranges). ``alpha`` carries every field.
ALPHA = """schema: 1
profile:
  id: alpha
  description: "test profile alpha"
consumers:
  - devbox
driver:
  kind: openvpn
  config: alpha.ovpn
  credentials:
    auth: auth
  tun: tap0
  endpoint:
    host: vpn.alpha.example
    addr: 192.0.2.10
    proto: udp
    port: 1194
  openvpn:
    dev: tap
    legacy: true
networks:
  proxy:
    subnet: 100.100.1.0/24
  egress:
    subnet: 100.100.101.0/24
listener:
  address: 100.100.1.3
  port: 1080
routes:
  domains:
    exact: []
    suffix:
      - alpha.example
  cidrs:
    - 10.250.0.0/16
exceptions:
  domains:
    exact:
      - public.alpha.example
    suffix: []
  cidrs: []
dns:
  servers:
    - 10.250.0.1
tunnel_all_allowed: false
hosts:
  git.alpha.example: 10.250.0.172
canary:
  host: 10.250.0.172
  port: 8080
  name: git.alpha.example
  http:
    path: /
    expect: 200
timings:
  connect_timeout: 60
  canary_interval: 30
  canary_timeout: 5
  canary_retries: 3
resources:
  limits:
    cpus: "0.50"
    memory: 128m
    pids: 64
"""

BETA = """schema: 1
profile:
  id: beta
consumers:
  - devbox
driver:
  kind: cpyvpn
  credentials:
    auth: auth
  otp: true
  tun: snxtun
  endpoint:
    host: vpn.beta.example
    addr: 198.51.100.20
    proto: tcp
    port: 443
networks:
  proxy:
    subnet: 100.100.2.0/24
  egress:
    subnet: 100.100.102.0/24
listener:
  address: 100.100.2.3
  port: 1080
routes:
  domains:
    exact:
      - app.beta.example
    suffix: []
  cidrs:
    - 10.251.0.0/24
dns:
  servers:
    - 10.251.0.1
canary:
  host: 10.251.0.5
  port: 22
timings:
  connect_timeout: 60
  canary_interval: 30
  canary_timeout: 5
  canary_retries: 3
resources:
  limits:
    cpus: "0.50"
    memory: 128m
    pids: 64
"""


def changed(text, old, new):
    """``text`` with ``old`` replaced; ValueError when the anchor is absent
    (the negative would then not test what it claims)."""
    if old not in text:
        raise ValueError("negative anchor not found: %r" % old)
    return text.replace(old, new, 1)


def write_set(directory, files):
    """``{name: text}`` -> the list of manifest paths in a fresh directory."""
    os.makedirs(directory, exist_ok=True)
    paths = []
    for name, text in sorted(files.items()):
        path = os.path.join(directory, name)
        write_text(path, text)
        paths.append(path)
    return paths


def validate(m, files, tmp, **kwargs):
    """Run load_and_validate on ``files`` in ``tmp``; returns the exception
    or the profiles list."""
    paths = write_set(tmp, files)
    try:
        return m.load_and_validate(paths, **kwargs)
    except m.ManifestError as exc:
        return exc


def make_bundle(root, auth=b"placeholder-user\nplaceholder-pass\n", config=b"client\ndev tap\n",
                auth_mode=0o600, config_mode=0o600, auth_link=False):
    """A bundle directory for profile ``alpha``; returns (auth_path, config_path)."""
    driver = os.path.join(root, "alpha", "driver")
    os.makedirs(driver, exist_ok=True)
    auth_path = os.path.join(driver, "auth")
    config_path = os.path.join(driver, "alpha.ovpn")
    if auth_link:
        target = os.path.join(root, "elsewhere")
        write_bytes(target, auth)
        os.symlink(target, auth_path)
    else:
        write_bytes(auth_path, auth)
        os.chmod(auth_path, auth_mode)
    write_bytes(config_path, config)
    os.chmod(config_path, config_mode)
    return auth_path, config_path


ENDPOINT_BLOCK = ("  endpoint:\n    host: vpn.alpha.example\n    addr: 192.0.2.10\n"
                  "    proto: udp\n    port: 1194\n")
CANARY_BLOCK = ("canary:\n  host: 10.250.0.172\n  port: 8080\n  name: git.alpha.example\n"
                "  http:\n    path: /\n    expect: 200\n")
# A profile whose listener equals a DNS server on port 53: the proxy network
# then lies inside a route, which V028 accepts only under an explicit
# exception — so this single profile carries one.
V041_PROFILE = changed(changed(changed(changed(changed(ALPHA,
    "    subnet: 100.100.1.0/24\n", "    subnet: 10.250.9.0/24\n"),
    "  address: 100.100.1.3\n", "  address: 10.250.9.3\n"),
    "  port: 1080\n", "  port: 53\n"),
    "    - 10.250.0.1\n", "    - 10.250.9.3\n"),
    "  cidrs: []\n", "  cidrs:\n    - 10.250.9.0/24\n")

# Stage A-2: a stand profile on the dummy driver with a one-time password
# (rule V151 admits it), full tunnel so that the canary may be any address.
# Valid as written; the V043 probes replace its canary endpoint only.
GAMMA = """schema: 1
profile:
  id: gamma
  description: "stand profile: dummy driver with a one-time password"
consumers:
  - devbox
driver:
  kind: dummy
  otp: true
  tun: g9sdummy0
networks:
  proxy:
    subnet: 100.100.20.0/24
  egress:
    subnet: 100.100.120.0/24
listener:
  address: 100.100.20.3
  port: 1080
routes:
  domains:
    exact: []
    suffix:
      - app.gamma.example
  cidrs: []
exceptions:
  domains:
    exact: []
    suffix: []
  cidrs: []
dns:
  servers:
    - 10.253.0.53
tunnel_all_allowed: true
hosts: {}
canary:
  host: 10.254.20.80
  port: 8080
  name: app.gamma.example
  http:
    path: /
    expect: 200
timings:
  connect_timeout: 60
  canary_interval: 30
  canary_timeout: 5
  canary_retries: 3
resources:
  limits:
    cpus: "0.50"
    memory: 128m
    pids: 64
"""
GAMMA_CANARY = "  host: 10.254.20.80\n  port: 8080\n"
GAMMA_LISTENER_PORT = "  port: 1080\n"
# The listener address of GAMMA and the port of the control-plane listeners.
GAMMA_LISTENER = "100.100.20.3"
# The literal the rule reads from the library, written out here on purpose:
# the negatives and the positives fix the number from outside the library.
CONTROL_PORT_NUMBER = 9900


def gamma_canary(host, port):
    """GAMMA with its canary endpoint replaced by ``(host, port)``."""
    return changed(GAMMA, GAMMA_CANARY, "  host: %s\n  port: %d\n" % (host, port))


# The canary pair is the control endpoint of the profile: the sidecar
# supervisor already listens there.
V043_PROFILE = gamma_canary(GAMMA_LISTENER, CONTROL_PORT_NUMBER)
# Same port, another address: not the control endpoint.
V043_OTHER_ADDRESS = gamma_canary("10.254.20.80", CONTROL_PORT_NUMBER)
# Same address, another port: not the control endpoint (and not V041: the
# listener port of GAMMA is 1080).
V043_OTHER_PORT = gamma_canary(GAMMA_LISTENER, 8080)
# A domain on the control port: compared with the listener address, a name
# is never equal to it.
V043_DOMAIN = gamma_canary("app.gamma.example", CONTROL_PORT_NUMBER)
# The listener (front) itself on the control port; the canary of GAMMA is
# left alone, so the rejection is V044 alone.
V044_PROFILE = changed(GAMMA, GAMMA_LISTENER_PORT, "  port: %d\n" % CONTROL_PORT_NUMBER)
# Both sides of the control endpoint taken: the listener port and the canary
# pair. V041 is broken as well (the listener equals the canary endpoint).
V043_V044_PROFILE = changed(V043_PROFILE, GAMMA_LISTENER_PORT, "  port: %d\n" % CONTROL_PORT_NUMBER)


NON_ROOT_UID = 65534  # the owner a root run gives the bundle files for the non-root negative


def bundle_kw(tmp, **bundle):
    # a fresh bundle directory per call: entries remove files and plant symlinks
    root = tempfile.mkdtemp(prefix="bundle-", dir=tmp)
    make_bundle(root, **bundle)
    return {"bundle_root": root}


def drop_config(tmp):
    kw = bundle_kw(tmp)
    os.remove(os.path.join(kw["bundle_root"], "alpha", "driver", "alpha.ovpn"))
    return kw


def drop_auth(tmp):
    kw = bundle_kw(tmp)
    os.remove(os.path.join(kw["bundle_root"], "alpha", "driver", "auth"))
    return kw



# (code, files, kwargs-or-callable(tmp)). Every entry is one V-code; the
# probe asserts that code in the message of the rejected set.
NEGATIVES = [
    ("V001", {"alpha.yaml": ALPHA + "extra: 1\n"}, {}),
    ("V002", {"alpha.yaml": changed(ALPHA, "  port: 1080\n", '  port: "1080"\n')}, {}),
    ("V003", {"alpha.yaml": changed(ALPHA, "  id: alpha\n", "")}, {}),
    ("V004", {"alpha.yaml": changed(ALPHA, 'description: "test profile alpha"',
                                     'description: "unterminated')}, {}),
    ("V005", {"alpha.yaml": ALPHA + "anchor: &a 1\n"}, {}),
    ("V005", {"alpha.yaml": "schema: 1\n" + ALPHA}, {}),            # duplicate key
    ("V005", {"alpha.yaml": ALPHA + "---\n"}, {}),                  # second document
    ("V010", {"alpha.yaml": ALPHA, "copy.yaml": ALPHA}, {}),
    ("V011", {"alpha.yaml": changed(ALPHA, "  id: alpha\n", "  id: Alpha\n")}, {}),
    ("V020", {"alpha.yaml": changed(changed(ALPHA, "    suffix:\n      - alpha.example\n",
                                            "    suffix: []\n"),
                                    "  cidrs:\n    - 10.250.0.0/16\n", "  cidrs: []\n")}, {}),
    ("V022", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.0/16\n", "    - 10.250.0.1/16\n")}, {}),
    ("V021", {"alpha.yaml": changed(ALPHA, "      - alpha.example\n", "      - Alpha.Example\n")}, {}),
    ("V023", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.0/16\n",
                                    "    - 10.250.0.0/16\n    - 10.250.0.0/16\n")}, {}),
    ("V024", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.0/16\n",
                                    "    - 10.250.0.0/16\n    - 198.18.0.0/15\n")}, {}),
    ("V025", {"alpha.yaml": ALPHA, "beta.yaml": changed(BETA, "    - 10.251.0.0/24\n",
                                                         "    - 10.251.0.0/24\n    - 10.250.5.0/24\n")}, {}),
    ("V025", {"alpha.yaml": ALPHA, "beta.yaml": changed(BETA, "      - app.beta.example\n",
                                                        "      - app.alpha.example\n")}, {}),
    ("V026", {"alpha.yaml": changed(ALPHA, "  cidrs: []\n", "  cidrs:\n    - 10.251.0.0/24\n"),
              "beta.yaml": BETA}, {}),
    ("V028", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.0/16\n",
                                    "    - 10.250.0.0/16\n    - 192.168.5.0/24\n")},
     {"direct_prefixes": ["192.168.0.0/16"]}),
    ("V031", {"alpha.yaml": ALPHA, "beta.yaml": changed(changed(BETA, "    subnet: 100.100.2.0/24\n",
                                                                 "    subnet: 100.100.1.0/24\n"),
                                                        "  address: 100.100.2.3\n", "  address: 100.100.1.4\n")}, {}),
    ("V031", {"alpha.yaml": changed(changed(ALPHA, "    subnet: 100.100.1.0/24\n", "    subnet: 100.100.0.0/24\n"),
                                     "  address: 100.100.1.3\n", "  address: 100.100.0.3\n")}, {}),
    ("V031", {"alpha.yaml": changed(ALPHA, "    subnet: 100.100.101.0/24\n", "    subnet: 100.100.1.0/24\n")}, {}),
    ("V030", {"alpha.yaml": changed(ALPHA, "    subnet: 100.100.1.0/24\n", "    subnet: 100.100.1.1/24\n")}, {}),
    ("V032", {"alpha.yaml": changed(ALPHA, "  address: 100.100.1.3\n", "  address: 100.100.9.3\n")}, {}),
    ("V032", {"alpha.yaml": changed(ALPHA, "  address: 100.100.1.3\n", "  address: 100.100.1.0\n")}, {}),
    ("V040", {"alpha.yaml": changed(ALPHA, "  port: 1080\n", "  port: 70000\n")}, {}),
    ("V041", {"alpha.yaml": V041_PROFILE}, {}),
    ("V043", {"gamma.yaml": V043_PROFILE}, {}),
    ("V044", {"gamma.yaml": V044_PROFILE}, {}),
    ("V050", {"alpha.yaml": ALPHA}, drop_auth),
    ("V051", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, auth=b"")),
    ("V052", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, auth_mode=0o644)),
    ("V053", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, auth=b"one\ntwo\nthree\n")),
    ("V054", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, auth_link=True)),
    ("V055", {"alpha.yaml": changed(ALPHA, "    auth: auth\n", "    auth: ../auth\n")}, {}),
    ("V055", {"alpha.yaml": changed(ALPHA, "  credentials:\n    auth: auth\n", "  credentials: {}\n")}, {}),  # auth slot missing
    ("V060", {"alpha.yaml": ALPHA}, drop_config),
    ("V061", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, config=b"")),
    ("V062", {"alpha.yaml": ALPHA}, lambda tmp: bundle_kw(tmp, config_mode=0o644)),
    ("V070", {"alpha.yaml": changed(ALPHA, "  servers:\n    - 10.250.0.1\n", "  servers: []\n")}, {}),
    ("V071", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.1\n", "    - 10.250.0.300\n")}, {}),
    ("V072", {"alpha.yaml": changed(ALPHA, "    - 10.250.0.1\n", "    - 10.253.0.1\n")}, {}),
    ("V080", {"alpha.yaml": changed(ALPHA, CANARY_BLOCK, "")}, {}),
    ("V081", {"alpha.yaml": changed(ALPHA, "  port: 8080\n", "  port: 0\n")}, {}),
    ("V082", {"alpha.yaml": changed(ALPHA, "  host: 10.250.0.172\n", "  host: 10.253.0.5\n")}, {}),
    ("V082", {"alpha.yaml": changed(ALPHA, "  host: 10.250.0.172\n", "  host: app.alpha.example\n")}, {}),
    ("V090", {"alpha.yaml": changed(ALPHA, "tunnel_all_allowed: false\n", 'tunnel_all_allowed: "false"\n')}, {}),
    ("V100", {"alpha.yaml": changed(ALPHA, "    pids: 64\n", "")}, {}),
    ("V101", {"alpha.yaml": changed(ALPHA, "    pids: 64\n", "    pids: 10\n")}, {}),
    ("V101", {"alpha.yaml": changed(ALPHA, '    cpus: "0.50"\n', '    cpus: "9.00"\n')}, {}),
    ("V101", {"alpha.yaml": changed(ALPHA, "    memory: 128m\n", "    memory: 8192m\n")}, {}),
    ("V110", {"alpha.yaml": changed(ALPHA, "  connect_timeout: 60\n", "  connect_timeout: 5\n")}, {}),
    ("V120", {"alpha.yaml": changed(ALPHA, "    host: vpn.alpha.example\n", "    host: Not_A_Host\n")}, {}),
    ("V120", {"alpha.yaml": changed(ALPHA, "    addr: 192.0.2.10\n", "    addr: 192.0.2.999\n")}, {}),
    ("V121", {"alpha.yaml": changed(ALPHA, "  git.alpha.example: 10.250.0.172\n",
                                    "  git.alpha.example: 10.253.0.7\n")}, {}),
    ("V122", {"alpha.yaml": changed(ALPHA, "  git.alpha.example: 10.250.0.172\n",
                                    "  git.alpha.example: 10.250.0.172\n  other.invalid: 10.250.0.7\n")}, {}),
    ("V123", {"alpha.yaml": changed(ALPHA, "  git.alpha.example: 10.250.0.172\n",
                                    "  git.alpha.example: 10.250.0.172\n  vpn.alpha.example: 10.250.0.5\n")}, {}),
    ("V130", {"alpha.yaml": changed(ALPHA, "  - devbox\n", "  - panel\n")}, {}),
    ("V131", {"alpha.yaml": changed(ALPHA, "consumers:\n  - devbox\n", "consumers: []\n")}, {}),
    ("V150", {"alpha.yaml": changed(ALPHA, "  kind: openvpn\n", "  kind: wireguard\n")}, {}),
    ("V151", {"alpha.yaml": changed(ALPHA, "  kind: openvpn\n", "  kind: openvpn\n  otp: true\n")}, {}),
    ("V152", {"alpha.yaml": changed(ALPHA, "  config: alpha.ovpn\n", "")}, {}),
    ("V152", {"beta.yaml": changed(BETA, "  kind: cpyvpn\n", "  kind: cpyvpn\n  config: beta.ovpn\n")}, {}),
    ("V153", {"alpha.yaml": changed(ALPHA, ENDPOINT_BLOCK, "")}, {}),
    ("V153", {"beta.yaml": changed(BETA, "  kind: cpyvpn\n", "  kind: dummy\n")}, {}),
    ("V154", {"alpha.yaml": changed(ALPHA, "  openvpn:\n    dev: tap\n", "  openvpn:\n    dev: tun\n    gateway: 10.250.0.1\n")}, {}),
    # A gateway value that is not an IPv4 address is a form violation.
    ("V002", {"alpha.yaml": changed(ALPHA, "    legacy: true\n", "    legacy: true\n    gateway: 10.250.0.999\n")}, {}),
]


def negative_rejects(m, entry, tmp):
    """True when the set of one NEGATIVES entry is rejected with its code."""
    code, files, kw = entry
    if callable(kw):
        kw = kw(tmp)
    result = validate(m, files, os.path.join(tmp, "neg-" + code), **kw)
    return isinstance(result, m.ManifestError) and result.has(code)


def test_yaml(h, m):
    expected_scalars = {
        "plain": "corp1", "single": "true", "double": "1080", "flag": True,
        "flag_off": False, "count": 42, "neg": -7, "yes_word": "yes", "no_word": "no",
        "on_word": "on", "off_word": "off", "leading_zero": 10, "hex_like": "0x1f",
        "float_like": "1.5", "date_like": "2026-12-15", "empty_value": None,
        "null_word": None,
    }
    h.equal("yaml-scalars", m.load_yaml(read(os.path.join(FIX_YAML, "ok-scalars.yaml"))), expected_scalars)
    structure = m.load_yaml(read(os.path.join(FIX_YAML, "ok-structure.yaml")))
    h.check("yaml-structure",
            structure == {"schema": 1, "list": ["a", {"b": 1, "c": [1, 2]}],
                          "flow_map": {"x": 1, "y": [2, 3]},
                          "flow_seq": ["a.corp1.example", "b.invalid"],
                          "text": "line one\nline two\n", "folded": "folded text",
                          "trailing": "value"}, repr(structure))
    h.equal("yaml-typed-values", m.load_yaml("a: yes\nb: True\nc: NO\nd: on\ne: Off\n"),
            {"a": "yes", "b": True, "c": "NO", "d": "on", "e": "Off"})
    for name, code in (("bad-bom.yaml", "V005"), ("bad-tab.yaml", "V004"),
                       ("bad-second-doc.yaml", "V005"), ("bad-dup-key.yaml", "V005"),
                       ("bad-anchor.yaml", "V005"), ("bad-tag.yaml", "V005"),
                       ("bad-alias-undefined.yaml", "V005")):
        exc = h.raises("yaml-" + name, m.ManifestError, m.load_yaml,
                       read_bytes(os.path.join(FIX_YAML, name)).decode("utf-8"), "f")
        if exc is not None:
            h.check("yaml-" + name + "-code", exc.has(code), "codes %s, expected %s: %s" % (sorted(exc.codes), code, exc))
            if name != "bad-bom.yaml":
                h.check("yaml-" + name + "-position",
                        re.search(r"line \d+ column \d+", exc.records[0].detail) is not None,
                        "no line/column in: %s" % exc.records[0].detail)
    # Inline negatives, one per forbidden construct.
    inline = {
        "alias": ("a: &x 1\nb: *x\n", "V005"),
        "explicit-local-tag": ("a: !x 1\n", "V005"),
        "complex-key": ("? [a, b]\n: c\n", "V005"),
        "nested-duplicate": ("a:\n  b: 1\n  b: 2\n", "V005"),
        "unclosed-quote": ("a: 'x\n", "V004"),
        "bad-indentation": ("a:\n  b: 1\n c: 2\n", "V004"),
        "tab-in-indent": ("a:\n\tb: 1\n", "V004"),
        "mapping-values-not-allowed": ("a: b: c\n", "V004"),
    }
    for name, (text, code) in sorted(inline.items()):
        exc = h.raises("yaml-inline-" + name, m.ManifestError, m.load_yaml, text, "f")
        if exc is not None:
            h.check("yaml-inline-" + name + "-code", exc.has(code), "codes %s, expected %s" % (sorted(exc.codes), code))
    # Byte order mark is refused before the parser sees it (the parser would skip it).
    exc = h.raises("yaml-bom-bytes", m.ManifestError, m.load_yaml, "\ufeffa: 1\n", "f")
    if exc is not None:
        h.check("yaml-bom-code", exc.has("V005"), str(exc))
    h.equal("yaml-plain-string-ports", m.load_yaml("port: 1080\n"), {"port": 1080})
    h.equal("yaml-quoted-string-ports", m.load_yaml('port: "1080"\n'), {"port": "1080"})
    # Only true/false and decimal integers are typed; the YAML 1.1 forms
    # (0o17, 0x1f, 1_000, 1:30, floats, dates) stay strings; 010 is decimal.
    h.check("yaml-scalar-typing-is-not-yaml-1-1", m.load_yaml("a: 010\nb: 0x1f\nc: 1_000\nd: 1:30\ne: 1.5\n")
            == {"a": 10, "b": "0x1f", "c": "1_000", "d": "1:30", "e": "1.5"},
            repr(m.load_yaml("a: 010\nb: 0x1f\nc: 1_000\nd: 1:30\ne: 1.5\n")))


def schema_objects(schema, path=""):
    """``[(path, object-schema)]`` of every ``type: object`` node."""
    found = []
    if isinstance(schema, dict):
        if schema.get("type") == "object":
            found.append((path, schema))
        for key, value in schema.items():
            if key == "properties" and isinstance(value, dict):
                for name, sub in value.items():
                    found.extend(schema_objects(sub, (path + "." + name).strip(".")))
            elif key in ("items", "additionalProperties", "propertyNames") and isinstance(value, dict):
                found.extend(schema_objects(value, path))
    return found


def schema_constraints(schema, path=""):
    """``[(path, keyword)]`` of every constraint keyword use in the schema.
    ``additionalProperties`` is excluded: it has the generic fallback V001
    and only one path overrides it."""
    found = []
    if isinstance(schema, dict):
        for key in schema:
            if key in CONSTRAINT_KEYWORDS:
                found.append((path, key))
        for key, value in schema.items():
            if key == "properties" and isinstance(value, dict):
                for name, sub in value.items():
                    found.extend(schema_constraints(sub, (path + "." + name).strip(".")))
            elif key in ("items", "additionalProperties") and isinstance(value, dict):
                found.extend(schema_constraints(value, path))
    return found


CONSTRAINT_KEYWORDS = frozenset([
    "const", "enum", "pattern", "format", "minItems", "maxItems", "uniqueItems",
    "minimum", "maximum", "maxLength", "minLength", "propertyNames",
])


def schema_pin_findings(m, schema):
    """The textual pins of the schema file: every object closed, every
    constraint keyword mapped to a code. Returns the list of findings."""
    findings = []
    try:
        m._VALIDATOR.check_schema(schema)
    except Exception as exc:  # jsonschema.SchemaError
        findings.append("not a valid schema: %r" % (exc,))
        return findings
    for path, node in schema_objects(schema):
        closed = node.get("additionalProperties") is False or (
            isinstance(node.get("additionalProperties"), dict) and path == "hosts")
        if not closed:
            findings.append("object %s is not closed with additionalProperties: false" % (path or "<root>"))
    for path, keyword in schema_constraints(schema):
        if (path, keyword) not in m.SCHEMA_CODES:
            findings.append("constraint (%r, %r) has no code in SCHEMA_CODES" % (path, keyword))
    return findings


def test_schema_pins(h, m):
    schema = json.loads(read(SCHEMA_PATH))
    h.equal("schema-valid-and-closed", schema_pin_findings(m, schema), [])
    h.equal("schema-form-version-const", schema["properties"]["schema"].get("const"), 1)
    h.check("schema-mapping-covers-used-keywords", set(m.KEYWORD_CODES) >= {"additionalProperties", "type", "required"},
            sorted(m.KEYWORD_CODES))
    tmp = temp_dir()
    try:
        broken = dict(schema)
        root = dict(broken["properties"])
        profile = dict(root["profile"])
        profile.pop("additionalProperties")
        root["profile"] = profile
        broken["properties"] = root

        def detector():
            return bool(schema_pin_findings(m, broken))
        h.mutation("schema-object-not-closed", detector)

        def detector2():
            return bool(schema_pin_findings(m, {"type": "object", "properties": {"x": {"type": "string", "minLength": 1}}}))
        h.mutation("schema-unmapped-constraint", detector2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_validator(h, vpnlib, m, tmp):
    active = m.load_and_validate(m.profile_paths_in(DEPLOY_PROFILES))
    h.equal("set-active-ids", [p.id for p in active], ["corp1", "corp2"])
    dummy = m.load_and_validate([os.path.join(DEPLOY_EXAMPLES, "dummy.yaml")])
    egress = m.load_and_validate([os.path.join(DEPLOY_EXAMPLES, "egress.yaml")])
    both = m.load_and_validate([os.path.join(DEPLOY_EXAMPLES, "dummy.yaml"),
                                os.path.join(DEPLOY_EXAMPLES, "egress.yaml")])
    h.equal("set-examples-single", [p.id for p in dummy] + [p.id for p in egress], ["dummy", "egress"])
    h.equal("set-examples-pair", [p.id for p in both], ["dummy", "egress"])
    h.equal("set-examples-descriptor-stable", vpnlib.set_descriptor(both), vpnlib.set_descriptor(list(reversed(both))))
    profiles = m.load_and_validate([os.path.join(DEPLOY_PROFILES, "corp1.yaml"),
                                    os.path.join(DEPLOY_PROFILES, "corp2.yaml"),
                                    os.path.join(DEPLOY_EXAMPLES, "dummy.yaml"),
                                    os.path.join(DEPLOY_EXAMPLES, "egress.yaml")])
    h.equal("set-all-four", [p.id for p in profiles], ["corp1", "corp2", "dummy", "egress"])
    corp1 = profiles[0]
    h.check("profile-model-named-fields",
            (corp1.kind, corp1.tun, corp1.config, dict(corp1.credentials), corp1.otp, corp1.endpoint,
             corp1.openvpn, corp1.proxy_subnet, corp1.egress_subnet, corp1.listener_address, corp1.listener_port,
             corp1.route_domains_exact, corp1.route_domains_suffix, corp1.route_cidrs,
             corp1.exception_domains_exact, corp1.exception_cidrs, corp1.dns_servers, corp1.tunnel_all_allowed,
             dict(corp1.hosts), corp1.canary_host, corp1.canary_port, corp1.canary_name, corp1.canary_http_path,
             corp1.canary_http_expect, corp1.connect_timeout, corp1.canary_interval, corp1.canary_timeout,
             corp1.canary_retries, corp1.cpus, corp1.memory, corp1.pids, corp1.consumers, corp1.description)
            == ("openvpn", "tap0", "corp1.ovpn", {"auth": "auth"}, False,
                m.Endpoint("vpn.corp1.example", "192.0.2.10", "udp", 1194), m.OpenvpnOptions("tap", True),
                "100.100.1.0/24", "100.100.101.0/24", "100.100.1.3", 1080,
                (), ("corp1.example", "git.corp1.example"), ("10.250.0.0/16", "192.0.2.128/25"),
                ("public.corp1.example",), (), ("10.250.0.1", "10.250.0.2"), False,
                {"git.corp1.example": "10.250.0.172"}, "10.250.0.172", 8080, "git.corp1.example", "/", 200,
                60, 30, 5, 3, "0.50", "128m", 64, ("devbox",), "Legacy OpenVPN profile (placeholders)"),
            _fields_of(corp1))
    h.check("profile-no-raw-dict", not hasattr(corp1, "raw") and not hasattr(corp1, "data")
            and isinstance(corp1.credentials, types.MappingProxyType) and isinstance(corp1.hosts, types.MappingProxyType),
            "the model leaks a raw mapping")
    h.equal("profile-parsed-helpers", (str(corp1.proxy_network), str(corp1.route_networks[1]), str(corp1.listener_ip),
                                       str(corp1.endpoint_ip), str(corp1.host_addresses["git.corp1.example"])),
            ("100.100.1.0/24", "192.0.2.128/25", "100.100.1.3", "192.0.2.10", "10.250.0.172"))
    h.check("profile-frozen", _frozen(corp1), "Profile is not frozen")
    corp2 = profiles[1]
    h.check("profile-corp2-defaults", (corp2.config, corp2.otp, corp2.openvpn, corp2.exception_domains_exact,
                                       dict(corp2.hosts), corp2.canary_name, corp2.description)
            == (None, True, None, (), {}, None, "cpyvpn profile with OTP (placeholders)"),
            "corp2 defaults differ: %r" % (corp2,))

    # One negative per V-code; the code must be in the message of the rejection.
    covered = set()
    orphan_warnings = []
    orphan = validate(m, {"alpha.yaml": changed(ALPHA, "      - public.alpha.example\n", "      - outside.invalid\n")},
                      os.path.join(tmp, "neg-v027"), warnings=orphan_warnings)
    if isinstance(orphan, list) and [w.code for w in orphan_warnings] == ["V027"]:
        covered.add("V027")
        h.ok("negative-V027")
    else:
        h.fail("negative-V027", "no V027 warning: result %r, warnings %r" % (orphan, orphan_warnings))
    try:
        m.load_and_validate([os.path.join(tmp, "neg-v170", "ghost.yaml")])
        h.fail("negative-V170", "an absent manifest was accepted")
    except m.ManifestError as exc:
        if exc.has("V170"):
            covered.add("V170")
            h.ok("negative-V170")
        else:
            h.fail("negative-V170", "rejected with %s" % sorted(exc.codes))
    for index, entry in enumerate(NEGATIVES):
        code, files, kw = entry
        if callable(kw):
            kw = kw(tmp)
        sub = os.path.join(tmp, "neg%d" % index)
        try:
            result = validate(m, files, sub, **kw)
        except ValueError as exc:
            h.fail("negative-" + code, "negative is not applicable: %s" % exc)
            continue
        if isinstance(result, m.ManifestError):
            if result.has(code):
                covered.add(code)
                h.ok("negative-" + code)
            else:
                h.fail("negative-" + code, "rejected with %s, expected %s: %s" % (sorted(result.codes), code, result))
        else:
            h.fail("negative-" + code, "the broken set was ACCEPTED (%s)" % [p.id for p in result])
    missing = sorted(set(ALL_V_CODES) - covered)
    h.equal("negative-covers-every-v-code", missing, [])
    h.equal("design-codes-not-proven-here", sorted(set(DESIGN_CODES) - set(ALL_V_CODES)), sorted(NOT_PRODUCED_BY_A1))
    h.equal("proven-codes-come-from-the-design-table", sorted(set(ALL_V_CODES) - set(DESIGN_CODES)), [])
    # Missing manifest path (V170) and every unreadable file is a rejection, never a skip.
    exc = h.raises("v170-missing-path", m.ManifestError, m.load_and_validate,
                   [os.path.join(tmp, "nope", "ghost.yaml")])
    if exc is not None:
        h.check("v170-code", exc.has("V170") and exc.records[0].profile_id == "ghost", str(exc))
    # Every violation is collected: two broken files give records for both.
    result = validate(m, {"alpha.yaml": changed(ALPHA, "  port: 1080\n", "  port: 70000\n"),
                          "beta.yaml": changed(BETA, "  kind: cpyvpn\n", "  kind: wireguard\n")},
                      os.path.join(tmp, "collect"))
    h.check("collect-all-violations", isinstance(result, m.ManifestError)
            and {v.profile_id for v in result.records} == {"alpha", "beta"}
            and result.for_profile("alpha")[0].code == "V040" and result.for_profile("beta")[0].code == "V150",
            str(result))
    h.check("error-str-is-the-report", isinstance(result, m.ManifestError)
            and str(result).splitlines() == ["%s: %s %s" % v for v in result.records], str(result))
    # Setup errors are a separate exception, not a violation of a profile.
    h.raises("setup-empty-paths", m.ManifestSetupError, m.load_and_validate, [])
    h.raises("setup-bad-direct-prefix", m.ManifestSetupError, m.load_and_validate,
             [os.path.join(DEPLOY_PROFILES, "corp1.yaml")], direct_prefixes=["10.0.0.0/33"])
    h.raises("setup-bad-bundle-root", m.ManifestSetupError, m.load_and_validate,
             [os.path.join(DEPLOY_PROFILES, "corp1.yaml")], bundle_root=os.path.join(tmp, "no-such-root"))
    h.raises("setup-empty-profiles-dir", m.ManifestSetupError, m.profile_paths_in, os.path.join(tmp, "void"))
    stray = os.path.join(tmp, "stray")
    os.makedirs(stray)
    write_text(os.path.join(stray, "notes.txt"), "x")
    h.raises("setup-non-yaml-entry", m.ManifestSetupError, m.profile_paths_in, stray)
    empty = os.path.join(tmp, "empty")
    os.makedirs(empty)
    h.raises("setup-no-profiles", m.ManifestSetupError, m.profile_paths_in, empty)

    # V027 is a warning: the set is accepted, the record reaches the caller's list.
    warnings = []
    orphan = changed(ALPHA, "      - public.alpha.example\n", "      - outside.invalid\n")
    accepted = validate(m, {"alpha.yaml": orphan}, os.path.join(tmp, "v027"), warnings=warnings)
    h.check("v027-warning-not-rejection", isinstance(accepted, list) and [v.code for v in warnings] == ["V027"]
            and warnings[0].profile_id == "alpha", "result %r, warnings %r" % (accepted, warnings))
    warnings2 = []
    validate(m, {"alpha.yaml": ALPHA}, os.path.join(tmp, "v027-ok"), warnings=warnings2)
    h.equal("v027-no-warning-when-narrowing", warnings2, [])
    # V028 both directions: an uncovered intersection is rejected, the same
    # route under the profile's own exception is accepted.
    lan = ["192.168.0.0/16"]
    shadowed = changed(ALPHA, "    - 10.250.0.0/16\n", "    - 10.250.0.0/16\n    - 192.168.5.0/24\n")
    result = validate(m, {"alpha.yaml": shadowed}, os.path.join(tmp, "v028-bad"), direct_prefixes=lan)
    h.check("v028-uncovered-intersection-rejected", isinstance(result, m.ManifestError) and result.has("V028"), repr(result))
    excused = changed(shadowed, "  cidrs: []\n", "  cidrs:\n    - 192.168.5.0/24\n")
    result = validate(m, {"alpha.yaml": excused}, os.path.join(tmp, "v028-ok"), direct_prefixes=lan)
    h.check("v028-covered-by-own-exception-accepted", isinstance(result, list), repr(result))
    half = changed(shadowed, "  cidrs: []\n", "  cidrs:\n    - 192.168.5.128/25\n")
    result = validate(m, {"alpha.yaml": half}, os.path.join(tmp, "v028-partial"), direct_prefixes=lan)
    h.check("v028-exception-covers-only-part-still-rejected",
            isinstance(result, m.ManifestError) and result.has("V028"), repr(result))
    # A route is also refused against the proxy/egress networks of every
    # profile and the transit network (direct prefixes without --direct-prefix).
    result = validate(m, {"alpha.yaml": changed(ALPHA, "    - 10.250.0.0/16\n", "    - 10.250.0.0/16\n    - 10.252.0.0/24\n"),
                          "beta.yaml": changed(BETA, "    subnet: 100.100.102.0/24\n", "    subnet: 10.252.0.0/24\n")},
                      os.path.join(tmp, "v028-egress-of-other"))
    h.check("v028-other-profile-egress-is-direct", isinstance(result, m.ManifestError) and result.has("V028"), repr(result))

    # Bundle: the positive path needs root; the branches that do not need
    # root are proven here, the rest is NOT PROVEN.
    if os.geteuid() != 0:
        h.not_proven("bundle-positive-root-owned", "owner root:root cannot be produced by uid %d; proven only as root" % os.geteuid())
    else:
        # The bundle of the test carries the material of ``alpha`` only, and
        # as root its files are root-owned: the set passes V052/V062. (The
        # first run as root — on the node — showed that this branch had never
        # executed: it asked for the material of ``corp1``.)
        kw = bundle_kw(tmp)
        outcome = validate(m, {"alpha.yaml": ALPHA}, os.path.join(tmp, "bundle-ok-root"), **kw)
        h.equal("bundle-positive-root-owned",
                repr(outcome) if isinstance(outcome, m.ManifestError) else [p.id for p in outcome], ["alpha"])
    kw = bundle_kw(tmp)
    if os.geteuid() == 0:
        # only root can produce a non-root owner: the same negative, with the owner changed
        for name in ("auth", "alpha.ovpn"):
            os.chown(os.path.join(kw["bundle_root"], "alpha", "driver", name), NON_ROOT_UID, NON_ROOT_UID)
    result = validate(m, {"alpha.yaml": ALPHA}, os.path.join(tmp, "bundle-ok-nonroot"), **kw)
    h.check("bundle-non-root-owner-is-v052-v062", isinstance(result, m.ManifestError)
            and result.codes <= {"V052", "V062"} and result.has("V052") and result.has("V062"), repr(result))
    secret = b"marker-user-7f3a\nmarker-pass-9c1d\n"
    kw = bundle_kw(tmp, auth=secret + b"extra\n")
    leak_dir = os.path.join(tmp, "leak")
    write_set(leak_dir, {"alpha.yaml": ALPHA})
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", leak_dir, "--bundle-root", kw["bundle_root"]])
    h.check("bundle-secret-never-printed", proc.returncode == 1 and "marker-user-7f3a" not in proc.stdout
            and "marker-pass-9c1d" not in proc.stderr and "marker" not in proc.stdout and "marker" not in proc.stderr
            and "V053" in proc.stdout, "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))


def _frozen(profile):
    try:
        profile.tun = "x"
    except dataclasses.FrozenInstanceError:
        return True
    return False


def _fields_of(profile):
    return {field.name: getattr(profile, field.name) for field in dataclasses.fields(profile)}


def test_control_port_rules(h, m, tmp):
    """Stage A-2: CONTROL_PORT, rule V043, the dummy kind of rule V151."""
    # The constant: the number fixed by the design, written out in this module
    # and not read back from the library; above the privileged range (the
    # router control process drops to uid 65534 before it opens its listener).
    h.equal("control-port-value", m.CONTROL_PORT, CONTROL_PORT_NUMBER)
    h.check("control-port-is-an-exported-int", "CONTROL_PORT" in m.__all__ and isinstance(m.CONTROL_PORT, int),
            "__all__ %s, type %s" % (sorted(m.__all__), type(m.CONTROL_PORT).__name__))
    h.check("control-port-above-privileged-range", 1024 < m.CONTROL_PORT < 65536, m.CONTROL_PORT)

    # V043: the negative is rejected with its code alone, and the line names
    # the cause (the listener of the supervisor, the second listener).
    result = validate(m, {"gamma.yaml": V043_PROFILE}, os.path.join(tmp, "v043-negative"))
    record = result.for_profile("gamma")[0] if isinstance(result, m.ManifestError) else None
    h.check("v043-negative-rejected-with-the-code-only",
            isinstance(result, m.ManifestError) and result.codes == {"V043"}
            and len(result.for_profile("gamma")) == 1, repr(result))
    h.check("v043-detail-names-the-cause",
            record is not None and "control endpoint" in record.detail and "second listener" in record.detail
            and "%s:%d" % (GAMMA_LISTENER, CONTROL_PORT_NUMBER) in record.detail,
            record.detail if record is not None else repr(result))
    # V044: the listener itself on the control port; rejected with its code
    # alone, the line names the cause (the supervisor, the second listener).
    result = validate(m, {"gamma.yaml": V044_PROFILE}, os.path.join(tmp, "v044-negative"))
    record = result.for_profile("gamma")[0] if isinstance(result, m.ManifestError) else None
    h.check("v044-negative-rejected-with-the-code-only",
            isinstance(result, m.ManifestError) and result.codes == {"V044"}
            and len(result.for_profile("gamma")) == 1, repr(result))
    h.check("v044-detail-names-the-cause",
            record is not None and "control port" in record.detail and "second listener" in record.detail
            and "%s:%d" % (GAMMA_LISTENER, CONTROL_PORT_NUMBER) in record.detail,
            record.detail if record is not None else repr(result))
    # Positive: the listener on another port passes (GAMMA as written).
    result = validate(m, {"gamma.yaml": GAMMA}, os.path.join(tmp, "v044-positive"))
    h.check("v044-positive-other-port", isinstance(result, list)
            and [(p.id, p.listener_address, p.listener_port) for p in result]
            == [("gamma", GAMMA_LISTENER, 1080)], repr(result))
    # Whatever the address is: the committed split example, another listener
    # address, the listener port set to the control port.
    other_address = changed(read(os.path.join(DEPLOY_EXAMPLES, "dummy.yaml")), "  port: 1080\n",
                            "  port: %d\n" % CONTROL_PORT_NUMBER)
    result = validate(m, {"dummy.yaml": other_address}, os.path.join(tmp, "v044-other-address"))
    h.check("v044-negative-whatever-the-address", isinstance(result, m.ManifestError)
            and result.codes == {"V044"}, repr(result))
    # V043 and V044 together: the canary pair and the listener port both take
    # the control endpoint. The same values break V041 as well (the listener
    # equals the canary endpoint): three rules, three records.
    result = validate(m, {"gamma.yaml": V043_V044_PROFILE}, os.path.join(tmp, "v043-v044"))
    h.check("v043-and-v044-reported-together",
            isinstance(result, m.ManifestError) and result.codes == {"V041", "V043", "V044"}
            and len(result.for_profile("gamma")) == 3, repr(result))

    # Positives: each differs from the V043 negative in one component only.
    for name, text in (("other-address", V043_OTHER_ADDRESS), ("other-port", V043_OTHER_PORT),
                       ("domain-canary", V043_DOMAIN)):
        result = validate(m, {"gamma.yaml": text}, os.path.join(tmp, "v043-positive-" + name))
        h.check("v043-positive-" + name, isinstance(result, list) and [p.id for p in result] == ["gamma"],
                repr(result))

    # V151: otp on the dummy driver is admitted (full tunnel, and the committed
    # split example with one line added); cpyvpn stays admitted; openvpn stays
    # rejected and the line names the kinds that are admitted.
    result = validate(m, {"gamma.yaml": GAMMA}, os.path.join(tmp, "v151-dummy-full-tunnel"))
    h.check("v151-dummy-otp-accepted",
            isinstance(result, list) and [(p.id, p.kind, p.otp) for p in result] == [("gamma", "dummy", True)],
            repr(result))
    dummy_otp = changed(read(os.path.join(DEPLOY_EXAMPLES, "dummy.yaml")), "  kind: dummy\n",
                        "  kind: dummy\n  otp: true\n")
    result = validate(m, {"dummy.yaml": dummy_otp}, os.path.join(tmp, "v151-dummy-split-example"))
    h.check("v151-dummy-example-otp-accepted",
            isinstance(result, list) and [(p.id, p.kind, p.otp) for p in result] == [("dummy", "dummy", True)],
            repr(result))
    result = validate(m, {"beta.yaml": BETA}, os.path.join(tmp, "v151-cpyvpn"))
    h.check("v151-cpyvpn-otp-accepted",
            isinstance(result, list) and [(p.id, p.kind, p.otp) for p in result] == [("beta", "cpyvpn", True)],
            repr(result))
    _code, files, _kw = negative_entry("V151")
    result = validate(m, files, os.path.join(tmp, "v151-openvpn"))
    record = result.for_profile("alpha")[0] if isinstance(result, m.ManifestError) else None
    h.check("v151-openvpn-otp-rejected",
            isinstance(result, m.ManifestError) and result.codes == {"V151"}, repr(result))
    h.check("v151-detail-names-the-admitted-kinds",
            record is not None and "kind is openvpn" in record.detail and "cpyvpn and dummy" in record.detail,
            record.detail if record is not None else repr(result))


def test_descriptors(h, vpnlib, m, tmp):
    profiles = m.load_and_validate(m.profile_paths_in(DEPLOY_PROFILES))
    corp1, corp2 = profiles
    # Golden values: a change here is a change of the descriptor contract —
    # every compose fragment must then be regenerated (profiles.py --check).
    h.equal("descriptor-golden-corp1", vpnlib.descriptor(corp1), "c6f114ab173f1722")
    h.equal("descriptor-golden-corp2", vpnlib.descriptor(corp2), "6d607a4a50dc6aea")
    h.equal("set-descriptor-golden", vpnlib.set_descriptor(profiles), "db69d5ded35a17dc")
    document = {"profile": {"id": "corp1"}, "driver": {"kind": "openvpn", "tun": "tap0"},
                "networks": {"proxy": {"subnet": "100.100.1.0/24"}, "egress": {"subnet": "100.100.101.0/24"}},
                "listener": {"address": "100.100.1.3", "port": 1080},
                "resources": {"limits": {"cpus": "0.50", "memory": "128m", "pids": 64}}}
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    h.equal("descriptor-is-sha256-of-canonical-json", vpnlib.descriptor(corp1),
            hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16])
    h.equal("descriptor-length-and-alphabet", (len(vpnlib.descriptor(corp1)), re.fullmatch(r"[0-9a-f]+", vpnlib.descriptor(corp1)) is not None),
            (16, True))
    text = read(os.path.join(DEPLOY_PROFILES, "corp1.yaml"))
    reformatted = ("# a comment line\n" + text.replace('cpus: "0.50"', "cpus: '0.50'")
                   .replace("description: \"Legacy OpenVPN profile (placeholders)\"", "description: 'Legacy OpenVPN profile (placeholders)'  # trailing"))
    again = m.load_and_validate(write_set(os.path.join(tmp, "desc-fmt"), {"corp1.yaml": reformatted,
                                                                        "corp2.yaml": read(os.path.join(DEPLOY_PROFILES, "corp2.yaml"))}))
    h.equal("descriptor-independent-of-formatting", [vpnlib.descriptor(p) for p in again],
            [vpnlib.descriptor(p) for p in profiles])
    h.equal("set-descriptor-independent-of-order", vpnlib.set_descriptor(profiles), vpnlib.set_descriptor([corp2, corp1]))
    h.check("set-descriptor-is-the-sorted-id-lines", vpnlib.set_descriptor(profiles) == hashlib.sha256(
        "\n".join(sorted("%s:%s" % (p.id, vpnlib.descriptor(p)) for p in profiles)).encode("utf-8")).hexdigest()[:16])
    other = changed(read(os.path.join(DEPLOY_PROFILES, "corp1.yaml")), "  tun: tap0\n", "  tun: tap1\n")
    retuned = m.load_and_validate(write_set(os.path.join(tmp, "desc-tun"), {"corp1.yaml": other}))
    h.check("descriptor-follows-compose-relevant-field", vpnlib.descriptor(retuned[0]) != vpnlib.descriptor(corp1)
            and vpnlib.set_descriptor([retuned[0], corp2]) != vpnlib.set_descriptor(profiles))
    other = changed(read(os.path.join(DEPLOY_PROFILES, "corp1.yaml")), "    - 10.250.0.2\n", "    - 10.250.0.3\n")
    retuned = m.load_and_validate(write_set(os.path.join(tmp, "desc-dns"), {"corp1.yaml": other}))
    h.equal("descriptor-ignores-non-compose-field", vpnlib.descriptor(retuned[0]), vpnlib.descriptor(corp1))
    h.raises("set-descriptor-duplicate-id", ValueError, vpnlib.set_descriptor, [corp1, corp1])
    h.equal("descriptor-vpnlib-and-manifest-agree", vpnlib.descriptor(corp1), m.descriptor(corp1))


def test_openvpn_gateway(h, vpnlib, m, tmp):
    """driver.openvpn.gateway: the explicit gateway of the tap segment (rule
    V154 keeps it on tap); a route detail, so it never enters a descriptor."""
    gw_alpha = changed(ALPHA, "    legacy: true\n", "    legacy: true\n    gateway: 10.250.0.1\n")
    accepted = validate(m, {"alpha.yaml": gw_alpha}, os.path.join(tmp, "gw-accepted"))
    h.check("openvpn-gateway-accepted-for-tap",
            isinstance(accepted, list) and accepted[0].openvpn.gateway == "10.250.0.1", repr(accepted))
    _code, files, _kw = negative_entry("V154")
    result = validate(m, files, os.path.join(tmp, "gw-tun"))
    record = result.for_profile("alpha")[0] if isinstance(result, m.ManifestError) else None
    h.check("openvpn-gateway-rejected-for-tun",
            isinstance(result, m.ManifestError) and result.codes == {"V154"}, repr(result))
    h.check("openvpn-v154-detail-names-tap",
            record is not None and "only allowed for dev tap" in record.detail and "point-to-point" in record.detail,
            record.detail if record is not None else repr(result))
    # The field is a route detail, not structure: the golden descriptors of the
    # placeholder set must not move when the real manifest names a gateway.
    with_gw = changed(read(os.path.join(DEPLOY_PROFILES, "corp1.yaml")), "    legacy: true\n",
                      "    legacy: true\n    gateway: 10.250.0.1\n")
    retuned = m.load_and_validate(write_set(os.path.join(tmp, "gw-desc"), {"corp1.yaml": with_gw}))
    h.equal("descriptor-ignores-openvpn-gateway", vpnlib.descriptor(retuned[0]), "c6f114ab173f1722")
    h.equal("set-descriptor-ignores-openvpn-gateway",
            vpnlib.set_descriptor([retuned[0], m.load_and_validate([os.path.join(DEPLOY_PROFILES, "corp2.yaml")])[0]]),
            "db69d5ded35a17dc")


def test_auth_format(h, vpnlib):
    good = [b"user\npass\n", b"user\npass", b"u\np\n", b"user@example\n" + b"x" * 255 + b"\n"]
    for index, data in enumerate(good):
        h.check("auth-format-accept-%d" % index, vpnlib.check_auth_format(data), repr(data))
    bad = [b"user\npass\r\n", b"user\npa\x00ss\n", b"user\n\tpass\n", b"user\n\n", b"\n", b"", b"user\n",
           b"a\nb\nc\n", b"a\nb\nc\n", b"user\n" + b"x" * 256 + b"\n", b"user \npass\n"[:-1] + b"\x7f\n", b"user\x1b\npass\n"]
    for index, data in enumerate(bad):
        h.check("auth-format-reject-%d" % index, not vpnlib.check_auth_format(data), repr(data))
    h.raises("auth-format-bytes-only", TypeError, vpnlib.check_auth_format, "user\npass\n")
    h.check("auth-format-accepts-non-ascii-bytes", vpnlib.check_auth_format("user\npassé\n".encode("utf-8")))
    # The format is the auth-user-pass file of the legacy driver: two lines, nothing else.
    h.check("auth-format-single-trailing-newline-only", not vpnlib.check_auth_format(b"user\npass\n\n"))


def test_cli(h, m, tmp):
    proc = run([PYTHON, VALIDATE_PY])
    h.check("cli-default-active-set", proc.returncode == 0 and "OK 2 profile(s): corp1 corp2" in proc.stdout
            and "bundle: NOT CHECKED" in proc.stdout and "REJECTED" not in proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", DEPLOY_PROFILES, "--print-descriptors"])
    lines = proc.stdout.splitlines()
    h.check("cli-print-descriptors", proc.returncode == 0 and "descriptor corp1 c6f114ab173f1722" in lines
            and "set-descriptor db69d5ded35a17dc" in lines, repr(lines))
    broken_dir = os.path.join(tmp, "cli-broken")
    shutil.copytree(DEPLOY_PROFILES, broken_dir)
    write_text(os.path.join(broken_dir, "corp2.yaml"), changed(read(os.path.join(DEPLOY_PROFILES, "corp2.yaml")),
                                                                "  kind: cpyvpn\n", "  kind: wireguard\n"))
    write_text(os.path.join(broken_dir, "corp1.yaml"), read(os.path.join(DEPLOY_PROFILES, "corp1.yaml"))
               .replace("  port: 1080\n", "  port: 0\n"))
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", broken_dir])
    h.check("cli-rejects-with-named-codes", proc.returncode == 1
            and [line for line in proc.stdout.splitlines() if re.match(r"^corp2: V150 ", line)]
            and [line for line in proc.stdout.splitlines() if re.match(r"^corp1: V040 ", line)]
            and "REJECTED 2 profile(s)" in proc.stdout and "OK " not in proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--bundle-root", os.path.join(tmp, "no-such-bundle")])
    h.check("cli-startup-error-bundle-root", proc.returncode == 2 and "startup error" in proc.stderr and not proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--direct-prefix", "10.0.0.0/33"])
    h.check("cli-startup-error-bad-prefix", proc.returncode == 2 and "direct prefix" in proc.stderr, repr(proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", SCHEMA_PATH])
    h.check("cli-startup-error-not-a-directory", proc.returncode == 2 and "not a directory" in proc.stderr, repr(proc.stderr))
    stray = os.path.join(tmp, "cli-stray")
    os.makedirs(stray)
    write_text(os.path.join(stray, "corp1.yaml"), read(os.path.join(DEPLOY_PROFILES, "corp1.yaml")))
    write_text(os.path.join(stray, "README.txt"), "x")
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", stray])
    h.check("cli-startup-error-stray-entry", proc.returncode == 2 and "non-YAML entry" in proc.stderr, repr(proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--transit-subnet", "100.100.1.0/24"])
    h.check("cli-transit-overlap-is-v031", proc.returncode == 1 and "corp1: V031 " in proc.stdout, repr(proc.stdout))
    proc = run([PYTHON, VALIDATE_PY, "--direct-prefix", "10.250.0.0/16"])
    h.check("cli-direct-prefix-is-v028", proc.returncode == 1 and "corp1: V028 " in proc.stdout, repr(proc.stdout))
    # Stage A-2: the operator sees the control-endpoint canary as a V043 line
    # and the dummy profile with a one-time password as accepted.
    v043_dir = os.path.join(tmp, "cli-v043")
    write_set(v043_dir, {"gamma.yaml": V043_PROFILE})
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", v043_dir])
    h.check("cli-rejects-control-endpoint-canary-with-v043", proc.returncode == 1
            and [line for line in proc.stdout.splitlines() if re.match(r"^gamma: V043 ", line)]
            and "REJECTED 1 profile(s), 1 violation(s)" in proc.stdout and "OK " not in proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))
    otp_dir = os.path.join(tmp, "cli-dummy-otp")
    write_set(otp_dir, {"dummy.yaml": changed(read(os.path.join(DEPLOY_EXAMPLES, "dummy.yaml")),
                                              "  kind: dummy\n", "  kind: dummy\n  otp: true\n")})
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", otp_dir])
    h.check("cli-accepts-dummy-with-otp", proc.returncode == 0 and "OK 1 profile(s): dummy" in proc.stdout
            and "REJECTED" not in proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr))
    proc = run([PYTHON, VALIDATE_PY, "--help"])
    h.check("cli-help-mentions-exit-codes-and-bundle", proc.returncode == 0 and "--bundle-root" in proc.stdout, repr(proc.stdout))


# ---- public hygiene -------------------------------------------------------

# A committed profile or its fixtures carry no real host name and no real
# address: names end in .example / .invalid, addresses lie in the
# documentation ranges (RFC 5737) and the private / reserved ranges the
# design itself names. File names are not host names.
DOMAIN_TOKEN = re.compile(r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![A-Za-z0-9_-])")
IP_TOKEN = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
FILE_SUFFIXES = frozenset(["py", "json", "yaml", "yml", "ovpn", "txt", "md", "sh", "conf", "cfg",
                           "service", "example", "invalid"])
EXACT_ALLOWED = frozenset(["json-schema.org"])  # the standard schema dialect identifier
ALLOWED_NETWORKS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "100.100.0.0/16")]


DATA_SUFFIXES = frozenset(["yaml", "yml", "json", "txt", "ovpn", "conf", "env", "ini"])
# In source code a dotted name is usually an attribute path (exc.message); only
# a public top-level domain marks a host name there.
PUBLIC_TLDS = frozenset(["com", "net", "org", "io", "ru", "edu", "gov", "dev", "cloud", "co", "me", "tv", "info", "biz", "name", "cz", "de", "uk", "su"])


def _strings(text):
    """String literals of a Python source; empty when it does not parse."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)]


def hygiene_findings(root):
    """Textual pin over every text file below ``root``: ``(file, finding)``.
    Host names are read from data files (and, under a public top-level
    domain, from source files); addresses from every text file."""
    findings = []
    for directory, _dirs, names in os.walk(root):
        for name in sorted(names):
            path = os.path.join(directory, name)
            try:
                text = read(path)
            except (UnicodeDecodeError, OSError):
                continue
            data_file = name.rsplit(".", 1)[-1].lower() in DATA_SUFFIXES
            # Python source is scanned in its string literals only: an
            # attribute path such as args.name is code, not a host name.
            scan = text if data_file or not name.endswith(".py") else "\n".join(_strings(text))
            for match in DOMAIN_TOKEN.finditer(scan):
                token = match.group(1)
                suffix = token.rsplit(".", 1)[1].lower()
                if scan[match.end():match.end() + 1] == "(":  # a call such as os.path.dirname(
                    continue
                if suffix in FILE_SUFFIXES or token.lower() in EXACT_ALLOWED:
                    continue
                if not data_file and suffix not in PUBLIC_TLDS:
                    continue
                if not (token.lower().endswith(".example") or token.lower().endswith(".invalid")):
                    findings.append((path, "host name outside *.example / *.invalid: %s" % token))
            for match in IP_TOKEN.finditer(text):
                address = ipaddress.ip_address(match.group(1))
                if not any(address in net for net in ALLOWED_NETWORKS):
                    findings.append((path, "address outside documentation and reserved ranges: %s" % address))
    return findings


def test_hygiene(h, tmp):
    findings = hygiene_findings(DEPLOY_VPN) + hygiene_findings(FIX_A1)
    h.equal("hygiene-deploy-vpn-and-fixtures", [f for f in findings], [])
    copy = os.path.join(tmp, "hygiene")
    shutil.copytree(DEPLOY_VPN, copy)
    with open(os.path.join(copy, "examples", "dummy.yaml"), "a", encoding="utf-8") as handle:
        handle.write("extra_host: vpn.real.example.net\n")
    h.mutation("hygiene-real-looking-name", lambda: any("vpn.real.example.net" in f[1] for f in hygiene_findings(copy)))
    with open(os.path.join(copy, "examples", "dummy.yaml"), "a", encoding="utf-8") as handle:
        handle.write("extra_pin: 8.8.8.8\n")
    h.mutation("hygiene-public-address", lambda: any("8.8.8.8" in f[1] for f in hygiene_findings(copy)))
    # In Python source only string literals are read as candidate host names.
    # A fresh tree: the copy above already carries the mutation lines.
    source_dir = os.path.join(tmp, "hygiene-source")
    os.mkdir(source_dir)
    source = os.path.join(source_dir, "probe.py")
    for label, body, flagged in (("attribute-path", "slot = args.name\n", False),
                                 ("host-literal", "host = 'vpn.real.example.net'\n", True)):
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(body)
        h.check("hygiene-python-source-" + label, bool(hygiene_findings(source_dir)) == flagged, body)


def test_pins(h):
    h.equal("pin-profile-files", sorted(os.listdir(DEPLOY_PROFILES)), ["corp1.yaml", "corp2.yaml"])
    h.equal("pin-example-files", sorted(os.listdir(DEPLOY_EXAMPLES)), ["dummy.yaml", "egress.yaml"])
    corp1 = read(os.path.join(DEPLOY_PROFILES, "corp1.yaml"))
    corp2 = read(os.path.join(DEPLOY_PROFILES, "corp2.yaml"))
    dummy = read(os.path.join(DEPLOY_EXAMPLES, "dummy.yaml"))
    egress = read(os.path.join(DEPLOY_EXAMPLES, "egress.yaml"))
    for needle in ("kind: openvpn", "config: corp1.ovpn", "auth: auth", "tun: tap0", "legacy: true", "dev: tap",
                   "host: 10.250.0.172", "name: git.corp1.example", "addr: 192.0.2.10", "proto: udp", "port: 1194",
                   "subnet: 100.100.1.0/24", "subnet: 100.100.101.0/24", "address: 100.100.1.3"):
        h.check("pin-corp1-has-" + needle.replace(" ", "-").replace(":", ""), needle in corp1, needle)
    for needle in ("kind: cpyvpn", "otp: true", "tun: snxtun", "addr: 198.51.100.20", "proto: tcp", "port: 443",
                   "subnet: 100.100.2.0/24", "subnet: 100.100.102.0/24", "address: 100.100.2.3",
                   "- app.corp2.example", "- 10.251.0.0/24", "- 10.251.0.1", "host: 10.251.0.5", "port: 22"):
        h.check("pin-corp2-has-" + needle.replace(" ", "-").replace(":", ""), needle in corp2, needle)
    h.check("pin-corp2-has-no-config-and-no-openvpn-block", "config:" not in corp2 and "openvpn:" not in corp2, corp2)
    for needle in ("id: dummy", "kind: dummy", "tun: g9sdummy0", "- 10.254.10.0/24", "- 10.254.10.53",
                   "host: 10.254.10.80", "port: 8080", "name: app.dummy.example", "path: /", "expect: 200"):
        h.check("pin-dummy-has-" + needle.replace(" ", "-").replace(":", ""), needle in dummy, needle)
    for needle in ("id: egress", "kind: dummy", "tunnel_all_allowed: true", "- api.egress.example", "cidrs: []",
                   "host: api.egress.example"):
        h.check("pin-egress-has-" + needle.replace(" ", "-").replace(":", ""), needle in egress, needle)
    everywhere = "".join(read(os.path.join(directory, name)) for directory, _d, names in os.walk(DEPLOY_VPN)
                         for name in names if name.endswith(".yaml"))
    h.check("pin-no-removed-field-driver-cpyvpn", "cpyvpn:" not in everywhere and "driver.cpyvpn" not in everywhere, everywhere)
    h.check("pin-corp1-canary-is-a-literal-inside-routes", "host: 10.250.0.172" in corp1 and "    - 10.250.0.0/16" in corp1)
    pins = [line.strip() for line in read(REQUIREMENTS_PATH).splitlines() if line.strip() and not line.startswith("#")]
    h.equal("pin-requirements-two-pins-only", pins, ["pyyaml==6.0.2", "jsonschema==4.23.0"])
    sources = [os.path.join(REPO_ROOT, "image", "vpn", "vpnlib", name) for name in ("__init__.py", "manifest.py")]
    sources += [VALIDATE_PY, os.path.join(TESTS_DIR, "test_p3v.py"), os.path.join(REPO_ROOT, "tests", "p3v", "_harness.py"),
                os.path.abspath(__file__)]
    for source in sources:
        h.check("py39-syntax-" + os.path.relpath(source, REPO_ROOT).replace(os.sep, "-"),
                _parses(source), "does not parse under the running interpreter")
    # The pin targets the invariant (no hand-written parser or schema executor
    # in the library), not the directory listing: other packages add their own
    # modules here (composegen, routerconf, frontconf, dnsprobe).
    vpnlib_names = sorted(os.listdir(os.path.join(REPO_ROOT, "image", "vpn", "vpnlib")))
    h.equal("pin-no-handwritten-parser-or-subset-executor-left",
            [name for name in vpnlib_names if name.endswith(".py") and name not in
             ("__init__.py", "manifest.py", "composegen.py", "routerconf.py", "frontconf.py", "dnsprobe.py")], [])
    h.check("pin-manifest-module-present", "manifest.py" in vpnlib_names, "manifest.py is gone")


def _parses(path):
    try:
        ast.parse(read(path), filename=path)
        return True
    except SyntaxError:
        return False


# ---- mutation self-tests over copies of the library -----------------------

_MUTANTS = [0]


def load_mutant(tmp, old, new):
    """A copy of vpnlib with one text mutation, importable as its own package
    (a fresh name each time: module caches never hand back a stale copy)."""
    source = read(os.path.join(REPO_ROOT, "image", "vpn", "vpnlib", "manifest.py"))
    if old not in source:
        raise ValueError("mutation target not found: %r" % old)
    _MUTANTS[0] += 1
    package = "vpnlib_mut%d" % _MUTANTS[0]
    home = os.path.join(tmp, package)
    os.makedirs(home, exist_ok=True)
    shutil.copy(os.path.join(REPO_ROOT, "image", "vpn", "vpnlib", "__init__.py"), os.path.join(home, "__init__.py"))
    write_text(os.path.join(home, "manifest.py"), source.replace(old, new, 1))
    shutil.copy(SCHEMA_PATH, os.path.join(tmp, "manifest-v1.schema.json"))  # second candidate of schema_path()
    sys.path.insert(0, tmp)
    try:
        return importlib.import_module(package + ".manifest")
    finally:
        sys.path.remove(tmp)


def accepts_yaml(mutant, text):
    try:
        mutant.load_yaml(text, "x")
        return True
    except mutant.ManifestError:
        return False


def negative_entry(code):
    return next(entry for entry in NEGATIVES if entry[0] == code)


def no_longer_rejects(mutant, code, tmp):
    """True when the mutant ACCEPTS the set that the library rejects with
    ``code`` — the probe is load-bearing."""
    entry = negative_entry(code)
    _c, files, kw = entry
    if callable(kw):
        kw = kw(tmp)
    sub = os.path.join(tmp, "mut-neg-" + code)
    os.makedirs(sub, exist_ok=True)
    result = validate(mutant, files, sub, **kw)
    return not isinstance(result, mutant.ManifestError)


# The two conditions of stage A-2 as the library writes them; a mutation that
# does not find its text is reported, never skipped.
V043_CONDITION = ('    if canary["port"] == CONTROL_PORT and listener_ip is not None '
                  'and _address(canary["host"]) == listener_ip:')
V044_CONDITION = '    if port == CONTROL_PORT:'
V151_CONDITION = '    if driver.get("otp", False) and kind not in ("cpyvpn", "dummy"):'

# (name, old text, new text, detector(mutant, tmp) -> True when the broken
# copy is recognised)
LIB_MUTATIONS = [
    ("loader-duplicate-key", "            if key in seen:", "            if False:",
     lambda mutant, tmp: accepts_yaml(mutant, "a: 1\na: 2\n")),
    ("loader-anchor", '        if getattr(event, "anchor", None):', "        if False:",
     lambda mutant, tmp: accepts_yaml(mutant, "a: &x 1\n")),
    ("loader-tag", '        if getattr(event, "tag", None):', "        if False:",
     lambda mutant, tmp: accepts_yaml(mutant, "a: !!str 1\n")),
    ("loader-bool-resolver", 're.compile(r"^(?:true|false|True|False|TRUE|FALSE)$"), list("tTfF"))',
     're.compile(r"^(?:true|false|True|False|TRUE|FALSE|yes|no)$"), list("tTfFyYnN"))',
     lambda mutant, tmp: mutant.load_yaml("a: yes\nb: no\n") != {"a": "yes", "b": "no"}),
    ("loader-int-constructor", "return int(node.value)",
     'return int(node.value, 8) if node.value.startswith("0") and len(node.value) > 1 else int(node.value)',
     lambda mutant, tmp: mutant.load_yaml("a: 010\n") != {"a": "010"}),
    ("schema-code-of-profile-id", '    ("profile.id", "pattern"): "V011",', '    ("profile.id", "pattern"): "V002",',
     lambda mutant, tmp: not _rejects_with(mutant, "V011", tmp)),
    ("rule-v024-reserved", '                out.append(Violation(pid, "V024", "%s intersects reserved block %s" % (text, reserved)))',
     "                pass", lambda mutant, tmp: not _rejects_with(mutant, "V024", tmp)),
    ("rule-v041-listener-conflict", '    if port == 53 and listener["address"] in dns["servers"]:', "    if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V041", tmp)),
    ("rule-v028-direct-prefix", "                if any(piece.overlaps(prefix) for piece in pieces):", "                if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V028", tmp)),
    ("rule-v025-route-overlap", "                if net_a.overlaps(net_b):", "                if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V025", tmp)),
    ("rule-v082-split-canary", "        elif not any(canary_ip in network for network in route_set):", "        elif False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V082", tmp)),
    ("rule-v053-auth-format", "    if auth and data and not check_auth_format(data):", "    if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V053", tmp)),
    ("rule-v032-listener-outside-proxy", "        if listener_ip not in proxy:", "        if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V032", tmp)),
    ("rule-v153-endpoint-by-kind", '        out.append(Violation(pid, "V153", "driver.endpoint is required for kind %s" % kind))',
     "        pass", lambda mutant, tmp: not _rejects_with(mutant, "V153", tmp)),
    # Stage A-2 (one mutation per side of each rule; the positives are checked
    # through _rejects_valid_set — a mutant that refuses a valid set is caught).
    ("rule-v043-removed", V043_CONDITION, "    if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V043", tmp)),
    ("rule-v043-port-without-address", V043_CONDITION, '    if canary["port"] == CONTROL_PORT:',
     lambda mutant, tmp: _rejects_valid_set(mutant, V043_OTHER_ADDRESS, tmp, "v043-port-only")),
    ("rule-v044-removed", V044_CONDITION, "    if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V044", tmp)),
    ("rule-v151-admits-openvpn", V151_CONDITION,
     '    if driver.get("otp", False) and kind not in ("cpyvpn", "dummy", "openvpn"):',
     lambda mutant, tmp: not _rejects_with(mutant, "V151", tmp)),
    ("rule-v151-forbids-dummy", V151_CONDITION,
     '    if driver.get("otp", False) and kind not in ("cpyvpn",):',
     lambda mutant, tmp: _rejects_valid_set(mutant, GAMMA, tmp, "v151-dummy")),
    ("control-port-value", "CONTROL_PORT = 9900", "CONTROL_PORT = 9901",
     lambda mutant, tmp: mutant.CONTROL_PORT != 9900),
    # Gateway of the tap segment: the rule must fire, and the field must be read.
    ("rule-v154-removed", '    if openvpn.get("gateway") and openvpn.get("dev") != "tap":', "    if False:",
     lambda mutant, tmp: not _rejects_with(mutant, "V154", tmp)),
    ("openvpn-gateway-not-read", 'driver["openvpn"].get("gateway")', "None",
     lambda mutant, tmp: (lambda result: not isinstance(result, mutant.ManifestError)
                          and result[0].openvpn.gateway is None)(
         validate(mutant, {"alpha.yaml": changed(ALPHA, "    legacy: true\n",
                                                 "    legacy: true\n    gateway: 10.250.0.1\n")},
                  os.path.join(tmp, "mut-gw-read")))),
]


def _rejects_valid_set(mutant, text, tmp, name):
    """True when the mutant REJECTS a one-profile set that is valid as
    written — the positive probe of that set is load-bearing."""
    result = validate(mutant, {"gamma.yaml": text}, os.path.join(tmp, "mut-valid-" + name))
    return isinstance(result, mutant.ManifestError)


def _rejects_with(mutant, code, tmp):
    entry = negative_entry(code)
    _c, files, kw = entry
    if callable(kw):
        kw = kw(tmp)
    sub = os.path.join(tmp, "mut-code-" + code)
    os.makedirs(sub, exist_ok=True)
    result = validate(mutant, files, sub, **kw)
    return isinstance(result, mutant.ManifestError) and result.has(code)


def test_mutations(h, m, tmp):
    for name, old, new, detector in LIB_MUTATIONS:
        try:
            mutant = load_mutant(tmp, old, new)
        except ValueError as exc:
            h.fail("mutation-" + name, "mutation is not applicable: %s" % exc)
            continue
        h.mutation(name, lambda mutant=mutant, detector=detector: detector(mutant, os.path.join(tmp, "mut-work")))
    # The negative probes themselves: a mutant that the probe cannot see
    # would be reported as undetected above; a probe that passes on the
    # unmodified library is a sanity control of the detector direction.
    h.check("mutation-control-unmodified-library-rejects",
            _rejects_with(m, "V024", os.path.join(tmp, "mut-control"))
            and not accepts_yaml(m, "a: 1\na: 2\n"), "the control on the real library did not reject")


def test_runner(h):
    spec = importlib.util.spec_from_file_location("p3v_runner", os.path.join(TESTS_DIR, "test_p3v.py"))
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    def proc(stdout, rc):
        return subprocess.CompletedProcess("t", rc, stdout, "")
    cases = [
        ("PASS", "PASS a\nSUMMARY t pass=1 fail=0 notproven=0\n", 0),
        ("FAIL", "FAIL a: x\nSUMMARY t pass=0 fail=1 notproven=0\n", 1),
        ("NOT PROVEN", "NOT PROVEN a: why\nPASS b\nSUMMARY t pass=1 fail=0 notproven=1\n", 3),
        ("UNPROVEN", "PASS a\n", 0),
        ("UNPROVEN", "PASS a\nPASS b\nSUMMARY t pass=1 fail=0 notproven=0\n", 0),
        ("UNPROVEN", "PASS a\nNOT PROVEN b: why\nSUMMARY t pass=1 fail=0 notproven=1\n", 0),
        ("UNPROVEN", "FAIL a: x\nSUMMARY t pass=0 fail=1 notproven=0\n", 3),
        ("FAIL", "PASS a\nSUMMARY t pass=1 fail=0 notproven=0\n", 2),
        ("FAIL", "", 1),
    ]
    for index, (expected, stdout, rc) in enumerate(cases):
        verdict = runner.judge("t", proc(stdout, rc), None)
        h.equal("runner-judge-%d-%s" % (index, expected.lower().replace(" ", "-")), verdict[0], expected)
    verdict = runner.judge("t", proc("PASS a\nSUMMARY t pass=1 fail=0 notproven=0\n", -9), "timeout after 1 s")
    h.equal("runner-judge-timeout", verdict[0], "FAIL")
    verdict = runner.judge("t", proc("PASS a\nSUMMARY other pass=1 fail=0 notproven=0\n", 0), None)
    h.equal("runner-judge-wrong-module-name", verdict[0], "UNPROVEN")
    h.equal("runner-discovers-this-module", [os.path.basename(p) for p in runner.discover("a1_manifest")], ["test_a1_manifest.py"])
    h.equal("runner-nothing-selected", runner.discover("no-such-module-xyz"), [])
    h.equal("runner-exit-2-when-nothing-selected", runner.main(["--only", "no-such-module-xyz"]), 2)
    h.check("runner-runs-modules-with-the-same-interpreter", "sys.executable" in read(os.path.join(TESTS_DIR, "test_p3v.py")))


def test_system_python(h):
    """The suite started with a python that has no jsonschema reports NOT
    PROVEN with the reason; the CLI reports a startup error."""
    if os.environ.get("P3V_INNER_RUN") == "1":
        h.not_proven("system-python-path", "nested run: the without-jsonschema path is not repeated")
        return
    system = shutil.which("python3")
    if system is None or os.path.realpath(system) == os.path.realpath(PYTHON):
        h.not_proven("system-python-path", "no second python3 on PATH to run the without-jsonschema path")
        return
    probe = subprocess.run([system, "-c", "import jsonschema"], capture_output=True, text=True)
    if probe.returncode == 0:
        h.not_proven("system-python-without-jsonschema", "%s has jsonschema; the reason path is not reachable" % system)
        return
    inner_env = dict(os.environ, P3V_INNER_RUN="1")
    proc = subprocess.run([system, os.path.abspath(__file__)], capture_output=True, text=True,
                          timeout=300, env=inner_env, cwd=REPO_ROOT)
    summary = re.search(r"^SUMMARY \S+ pass=(\d+) fail=(\d+) notproven=(\d+)$", proc.stdout, re.M)
    h.check("without-jsonschema-module-is-not-proven", proc.returncode == 3 and summary is not None
            and summary.group(2) == "0" and int(summary.group(3)) >= 2
            and "NOT PROVEN vpnlib-manifest-import: " in proc.stdout and "research-p3v-venv" in proc.stdout
            and "FAIL " not in proc.stdout,
            "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
    proc = run([system, VALIDATE_PY])
    h.check("without-jsonschema-cli-is-startup-error", proc.returncode == 2 and "startup error" in proc.stderr
            and "requirements.txt" in proc.stderr, "rc=%s stderr=%r" % (proc.returncode, proc.stderr))


def main():
    h = Harness(MODULE)
    tmp = temp_dir()
    try:
        vpnlib = load_vpnlib(h)
        if vpnlib is not None:
            try:
                from vpnlib import manifest as m
            except ImportError as exc:
                vpnlib = None
                h.not_proven("vpnlib-manifest-import", LIBRARY_REASON % exc)
        if vpnlib is not None:
            test_yaml(h, m)
            test_schema_pins(h, m)
            test_validator(h, vpnlib, m, tmp)
            test_control_port_rules(h, m, tmp)
            test_descriptors(h, vpnlib, m, tmp)
            test_openvpn_gateway(h, vpnlib, m, tmp)
            test_auth_format(h, vpnlib)
            test_cli(h, m, tmp)
            test_hygiene(h, tmp)
            test_pins(h)
            test_mutations(h, m, tmp)
        test_runner(h)
        test_system_python(h)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())


