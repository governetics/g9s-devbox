"""cpyvpn adapter: the process is ``cpyvpn_launch.py``, values stay in-process.

RB-3: the command line of the driver process carries no credential value.
The launcher (same directory) reads the login from the mounted credential
file, builds ``sys.argv`` in memory and calls the console entry point of
the driver package in-process. The password goes the wrapper's way: a tmpfs file
``0600`` named in ``--passwd-script 'cat …'`` — a path, not a value — which
the supervisor removes when it exits.

The one-time code (design 61-control-plane.md section 5, RB-A2-05) goes to
the driver through the supervisor's PTY, written only after the prompt
declared below; the operator sends it through the router's control endpoint
(Amendment A-7) — nothing is asked on the container's own stdin.

Pinned upstream facts (commit db5acf5): the console entry point is
``cpyvpn.client:main`` (setup.cfg); ``main()`` calls ``parser.parse_args()``
without an argument, i.e. it reads ``sys.argv[1:]``, and returns without
``sys.exit``; ``-u`` suppresses the login prompt, a password from
``--passwd-script`` suppresses the password prompt, so only the one-time
code is asked interactively.

Prompts of the pinned commit (``cpyvpn/cui.py`` 16-33: ``ask_str`` is
``input(drop_colon(pref) + ": ")``, ``ask_pwd`` is ``getpass`` of the same
text — a question therefore always ends with ``": "``; ``cpyvpn/ma.py``:
``MultiChallenge`` asks ``'Your input'`` — through ``ask_str`` for the
Dynamic ID factor (authType 6) and through ``ask_pwd`` for any other;
``cpyvpn/auth.py``: the legacy login asks the second factor with the
question **of the gateway** — the ``prompt`` field of its answer
``authn_status: continue`` (``_extract_ac``: ``ask_pwd``, ``ask_str`` for
the ``sms`` factor); ``Login`` asks the realm selection and the keyfob PIN):

* the one-time code — ``OTP_PROMPT``, matched on the unfinished tail read
  as the stripped line (the blanks at both ends do not matter):
  ``Your input: `` of ``MultiChallenge`` — the driver's own text, from the
  start of the line; or a question that names the OTP — there the text
  before it on the line does not matter either, as long as it carries no
  colon: a line of the form ``key: value`` is not a question. The wording
  of the second is the gateway's, not the driver's, so it is recognised by
  the word, not by the whole sentence. Measured on the real gateway
  (2026-12-17): ``Standard login``, then ``Enter OTP code: ``;
* before it: ``Index [1-N]:`` of the realm selection (``Select login
  option`` is printed as a line before the numbered options) and
  ``Keyfob PIN: `` — ``OTP_PRE_PROMPTS``, each ending the attempt as
  ``unexpected-prompt`` with its label: the realm is the choice of the
  access contour and stays with the operator, nothing is answered here;
* the password prompt has the server's caption, which the adapter cannot
  list: with the password substitution working it never appears; a tail
  ending like a request for input that is neither of the above is caught by
  the generic rule of ``adapters.UNKNOWN_PROMPT``.

Found in the real environment (2026-12-17): with ``Your input: `` as the
only text the adapter met the gateway's question as
``unexpected-prompt (password-prompt)`` and the code was never written —
the operator's two attempts. The question is now recognised by the word
(the decision of the operator: the prompt is not compared as a whole — a
part of it, or the stripped line).

``otp: true`` for this driver therefore means the second factor: Dynamic ID
(``Your input``) or a gateway question that names the OTP; other factors
are a named limit (the real contour is proven on stage D).

Bootstrap proxy (real environment, 2026-12-17): the pinned driver fetches
the publisher certificate of an incomplete chain by the AIA link of the
certificate — an ordinary HTTP request that cannot leave the sidecar (the
resolver is the DNS of the profile, the kill-switch lets out only the
endpoint). ``prepare`` therefore writes ``http_proxy`` (the router's plain
HTTP bootstrap listener on the router's own address in the proxy network of
this profile, port ``vpnlib.manifest.BOOTSTRAP_PORT``; the listener has no
rules of its own, the common routing rules decide) and ``no_proxy`` (the
gateway host: it sits under this profile's own domain rules, through the
proxy it would be sent back into the profile's own tunnel — the endpoint
stays direct, through the pinhole).
"""

import json
import os
import stat

from adapters import AdapterError, SESSION_TERM
from vpnlib import check_auth_format
from vpnlib.manifest import BOOTSTRAP_PORT, router_proxy_address

OTP_PROMPT = rb"(?:^|[\r\n])[ \t]*(?:Your input|(?i:[^:\r\n]*otp[^:\r\n]*)):[ \t]*$"
OTP_PRE_PROMPTS = (
    (rb"Select login option\r?\n", "realm-selection"),
    (rb"(?:^|[\r\n])Index \[1-\d+\]:$", "realm-selection"),
    (rb"(?:^|[\r\n])Keyfob PIN: $", "keyfob-pin"),
)
PROMPT_TIMEOUT = 60
OTP_SEND_DELAY = 0.2


class Adapter:
    kind = "cpyvpn"

    otp_prompt = OTP_PROMPT
    otp_pre_prompts = OTP_PRE_PROMPTS
    prompt_timeout = PROMPT_TIMEOUT
    otp_send_delay = OTP_SEND_DELAY
    session_term = SESSION_TERM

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
            # The driver's own HTTP(S) requests: bootstrap proxy of the
            # router (common rules), the gateway itself stays direct.
            "http_proxy": "http://%s:%d" % (router_proxy_address(profile), BOOTSTRAP_PORT),
            "no_proxy": profile.endpoint.host,
        }
        launch_path = os.path.join(work, "launch.json")
        _write_json(launch_path, launch)
        return {"pass": pass_path, "launch": launch_path}

    def argv(self, profile, paths):
        return [paths["python"], paths["launch"]]

    def env(self, profile):
        return {}

    def gateway_from_event(self, event, profile=None):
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
