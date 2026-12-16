#!/usr/bin/env python3
"""H — the P3V test stand in its two deliveries (stage A-2, package T).

Probes of tests/stand/p3v/** (design 65-tests-and-stand-a2.md sections 2-4):

1. TEXTUAL PINS — the files of the stand keep the names of stage A and gain
   the panel helper and the scenario scripts; every ★ of the registry has its
   scenario (mutation: a missing file turns red); every scenario carries the
   form of section 3 (name, reference, _lib.sh, scenario_begin, cleanup);
   `converged` is required only after the code of a terminal (RB-A2-03) and
   the verdicts and reasons named are the client's; the README passes no
   --project to host-prep and names no way of entering the code but
   g9s-vpn; panel.sh keeps the token out of every argument (curl -K, 0600,
   private directory) and offers every API function; the images of the panel
   stand are digest references.
2. BEHAVIOURAL — the stand profiles pass the validator (V043 / V044 alive on
   them); the generator and the renderer accept the stand set in a temporary
   copy of deploy/ (the files of the repository untouched, compared by
   bytes); the Compose client renders the local stand set with ZERO published
   ports and accepts the panel template (NOT PROVEN without a Compose CLI);
   the terminal helper types the code after the prompt only, never prints it
   itself, stops on a missing prompt, on the window and on --close-after-code;
   the panel helper drives a double of the API (create, assign, configure,
   deploy, the row with its verdict, the waits, the restart, the removal)
   with the token in the header of every request and in no argument.
3. MUTATION SELF-TESTS — each checker goes red on a broken copy; the summary
   prints how many executed and how many rejected. The public-hygiene pin
   over tests/stand/p3v/** turns red on a real-looking address, a profile
   outside the set or a token of a client contour.
The runner needs no registration (tests/test_p3v.py discovers by name): the
codes g, p and h select the three new modules — pinned.
"""

import ast
import copy
import http.server
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading

from _harness import Harness, PYTHON, REPO_ROOT, VALIDATE_PY, one_line, read, read_bytes, run, temp_dir, write_text

try:
    import yaml
except ImportError as exc:  # the validator and the generator need it; reported as NOT PROVEN below
    yaml = None
    YAML_REASON = str(exc)

MODULE = "h_stand"
DEPLOY = os.path.join(REPO_ROOT, "deploy")
STAND = os.path.join(REPO_ROOT, "tests", "stand", "p3v")
SCENARIOS = os.path.join(STAND, "scenarios")
PANEL = os.path.join(STAND, "panel", "panel.sh")
LIB = os.path.join(SCENARIOS, "_lib.sh")
TERM = os.path.join(SCENARIOS, "_otp_term.py")
README = os.path.join(STAND, "README.md")
ENV_EXAMPLE = os.path.join(STAND, "env.stand.example")
ALLOWLIST = os.path.join(REPO_ROOT, "tests", "p3v", "not-proven-allowlist.txt")
RUNNER = os.path.join(REPO_ROOT, "tests", "test_p3v.py")
PROFILES = os.path.join(STAND, "profiles")
EXTRA = os.path.join(STAND, "extra")
CREDENTIALS = os.path.join(STAND, "credentials")
TRANSIT = "100.100.200.0/24"
# The scenarios of the base template (no VPN variant, no OTP profile): converged without a code is their point.
BASE_ONLY = {"S-M20-C6"}
BASH = shutil.which("bash")
DOCKER = shutil.which("docker")

# The registry of design 65 section 1 as the package prompt names it: S-M15-B5
# (a real reboot of the node) is a separate operator's sanction, not a file.
SCENARIO_NAMES = ["S-M14-P1", "S-M14-P2", "S-M14-G1", "S-M14-05", "S-M14-06",
                  "S-M15-B1", "S-M15-B2", "S-M15-B3", "S-M15-B4", "S-M15-B6", "S-M15-P1",
                  "S-M20-C1", "S-M20-C2", "S-M20-C3", "S-M20-C4", "S-M20-C5", "S-M20-C6", "S-M20-C7", "S-M20-C8",
                  "S-M20-P1", "S-M20-P2", "S-M20-R1", "S-M20-R2"]
PANEL_FUNCTIONS = ["panel_init", "panel_fini", "create_project", "patch_template", "assign", "configure", "deploy",
                   "row", "wait_applied", "wait_converged", "restart_service", "recreate", "reapply",
                   "remove_from_node", "delete_project"]
VERDICTS = {"CONNECTED", "ERROR", "NOT_READY", "OTP_IN_LOGS", "NOT_RUNNING"}
# Reasons the scenarios expect after a verdict (the dictionary of 61-control-plane.md sections 2.1 and 4).
REASONS = {"otp-required", "driver-exited", "connect-timeout", "rate-limited", "awaiting-otp"}
STAND_IDS = {"corp1", "corp2", "corp3", "corpcred"}
# Placeholders only: the reserved block of the design, RFC 1918, RFC 5737.
PLACEHOLDER_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "100.100.0.0/16", "10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
# The working installation (the active set of the product): its placeholders must not be the stand's.
WORKING_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "100.100.0.0/24", "100.100.1.0/24", "100.100.2.0/24", "100.100.101.0/24", "100.100.102.0/24",
    "10.250.0.0/16", "10.251.0.0/24"))
REGISTRY = "ghcr.io"
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|dev|local|internal)\b")
# <prefix>-<id> names: vpn-corp<id> / proxy-corp<id> / egress-corp<id> and the
# panel keys vpn-manifest-<id> / vpn-cred-<id>-… / vpn-driver-<id>-… carry a
# profile id; any other vpn-<word> is one of the product's own names.
PROFILE_RE = re.compile(r"\b(?:vpn|proxy|egress)-(corp[a-z0-9]*)\b")
KEY_RE = re.compile(r"\bvpn-(?:manifest|cred|driver)-(corp[a-z0-9]*)")
SHAPED_RE = re.compile(r"\b(?:vpn|proxy|egress)-([a-z]+)")
NON_PROFILE = {"transit", "healthcheck", "build", "port", "otp", "client", "sidecar", "router", "route", "dummy",
               "openvpn", "cpyvpn", "base", "images", "standalone", "panel", "push", "ctl", "conf", "init", "lib",
               "profile", "template", "manifest", "cred", "driver"}
# Tokens that would carry a real client contour into a public repository.
FORBIDDEN_TOKENS = ("sample-account", "sample-node-alias", "sample/secrets")
SYNTHETIC_CODE = "482913"   # a test value, never a real one


def stand_files():
    """[(relative name, text)] of every text file of the stand, sorted; the
    operator inputs (.env*) are never part of the tree."""
    found = []
    for directory, _dirs, names in os.walk(STAND):
        for name in sorted(names):
            if name.startswith(".env"):
                continue
            path = os.path.join(directory, name)
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    found.append((os.path.relpath(path, STAND), handle.read()))
            except (UnicodeDecodeError, OSError):
                continue
    return sorted(found)


def hygiene_findings(texts):
    """[finding]: addresses outside the placeholder ranges, real-looking
    domains (the registry is the one allowed), profile names outside the
    stand set, a token of a real client contour."""
    findings = []
    for name, text in texts:
        for literal in IPV4_RE.findall(text):
            if not any(ipaddress.ip_address(literal) in net for net in PLACEHOLDER_NETWORKS):
                findings.append("%s: address %s outside the placeholder ranges" % (name, literal))
        for domain in DOMAIN_RE.findall(text.replace(REGISTRY, "")):
            findings.append("%s: a real-looking domain name %s" % (name, domain))
        for pid in PROFILE_RE.findall(text) + KEY_RE.findall(text):
            if pid not in STAND_IDS:
                findings.append("%s: profile name %r outside the stand set" % (name, pid))
        for word in SHAPED_RE.findall(text):
            if not word.startswith("corp") and word not in NON_PROFILE:
                findings.append("%s: a name shaped like a profile (%r) outside the stand set" % (name, word))
        for token in FORBIDDEN_TOKENS:
            if token in text:
                findings.append("%s: a token of a real client contour (%s)" % (name, token))
    return findings


def scenario_findings(directory):
    """[(scenario, finding)]: a ★ of the registry without its file, a file
    outside the registry, a file without the form of section 3."""
    findings = []
    present = sorted(name[:-3] for name in os.listdir(directory) if re.match(r"S-M\d\d-", name) and name.endswith(".sh"))
    for name in SCENARIO_NAMES:
        if name not in present:
            findings.append((name, "no scenario file"))
    for name in present:
        path = os.path.join(directory, name + ".sh")
        if name not in SCENARIO_NAMES:
            findings.append((name, "not in the registry of design 65 section 1"))
        if not os.path.exists(path):
            continue
        text = read(path)
        lines = text.split("\n")
        if len(lines) < 2 or not lines[1].startswith("# %s — " % name):
            findings.append((name, "the second line does not name the scenario and what it proves"))
        if not re.search(r"Amendment|RB-A2-|65-tests-and-stand-a2", text):
            findings.append((name, "no reference to an Amendment or a delta"))
        for needle in (". ./scenarios/_lib.sh", "scenario_begin %s " % name, "cleanup() {"):
            if needle not in text:
                findings.append((name, "missing %r" % needle))
        if not os.stat(path).st_mode & 0o111:
            findings.append((name, "not executable"))
        # RB-A2-03: converged is required only after the code of a terminal —
        # except on the base template (no OTP profile there).
        if "wait_converged" in text and not ("otp_connect" in text or "otp-connect" in text) \
                and name not in BASE_ONLY:
            findings.append((name, "waits for converged without a code entered on a terminal"))
        if re.search(r"(printf|echo)[^\n]*\|\s*(?:\\$D\s+exec\s+(?:-i\S*\s+)*)?g9s-vpn connect", text):
            findings.append((name, "the code is piped into the client"))
    return findings


def verdict_findings(texts):
    """Scenarios name the verdicts and the reasons of the client only
    (image/vpn-client/g9s-vpn; 67-a2-integration-notes.md, block G)."""
    findings = []
    for name, text in texts:
        for verdict, reason in re.findall(r'verdict_in "\$1" ([A-Z_]+)(?: ([a-z-]+))?', text):
            if verdict not in VERDICTS:
                findings.append("%s: verdict %r is not in the dictionary of the client" % (name, verdict))
            if reason and reason not in REASONS:
                findings.append("%s: reason %r is not a reason the scenarios may expect" % (name, reason))
    return findings


def shell_syntax(paths):
    """[(path, error)] of `bash -n` over the shell files; None without bash."""
    if BASH is None:
        return None
    problems = []
    for path in paths:
        proc = subprocess.run([BASH, "-n", path], capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            problems.append((os.path.relpath(path, STAND), one_line(proc.stderr)))
    return problems


def load_profile(path):
    return yaml.safe_load(read(path))


def profile_findings(profiles_dir=PROFILES, extra_dir=EXTRA, credentials_dir=CREDENTIALS):
    """Static pins on the stand profiles: kinds, the OTP profile, the control
    point free (V043 / V044 by hand), placeholders, no overlap with the
    working installation."""
    findings = []
    profiles = {}
    for pid, directory in (("corp1", profiles_dir), ("corp2", profiles_dir), ("corp3", extra_dir), ("corpcred", credentials_dir)):
        path = os.path.join(directory, pid + ".yaml")
        if not os.path.exists(path):
            findings.append("%s.yaml missing" % pid)
            continue
        profiles[pid] = load_profile(path)
    for pid, doc in profiles.items():
        driver, listener, canary = doc["driver"], doc["listener"], doc["canary"]
        networks = [ipaddress.ip_network(doc["networks"][key]["subnet"]) for key in ("proxy", "egress")]
        routes = [ipaddress.ip_network(net) for net in doc["routes"]["cidrs"]]
        if driver["kind"] != ("openvpn" if pid == "corpcred" else "dummy"):
            findings.append("%s: kind %r" % (pid, driver["kind"]))
        if bool(driver.get("otp", False)) != (pid == "corp2"):
            findings.append("%s: otp should be %s" % (pid, pid == "corp2"))
        if listener["port"] == 9900:
            findings.append("%s: listener on the control port" % pid)
        if canary["port"] == 9900 and canary["host"] == listener["address"]:
            findings.append("%s: the canary pair is the control endpoint" % pid)
        for net in networks + routes:
            if net.network_address not in ipaddress.ip_network("100.100.0.0/16") \
                    and net.network_address not in ipaddress.ip_network("10.0.0.0/8"):
                findings.append("%s: network %s outside the placeholder ranges" % (pid, net))
            for working in WORKING_NETWORKS:
                if net.overlaps(working):
                    findings.append("%s: network %s overlaps the working installation (%s)" % (pid, net, working))
    return findings, profiles


def validator(directory, transit=TRANSIT):
    """(returncode, output) of validate.py over a profiles directory."""
    proc = run([PYTHON, VALIDATE_PY, "--profiles-dir", directory, "--transit-subnet", transit], timeout=120)
    return proc.returncode, proc.stdout + proc.stderr


def generated_copy(directory, profiles_dir, variants):
    """A temporary copy of deploy/ with the regions written for the stand
    profiles and the variants rendered: (deploy copy, {variant: path},
    [(step, returncode, output)])."""
    steps = []
    deploy_copy = os.path.join(directory, "deploy")
    shutil.copytree(DEPLOY, deploy_copy)
    model = os.path.join(deploy_copy, "compose.model.yml")
    proc = run([PYTHON, os.path.join(DEPLOY, "vpn", "profiles.py"), "--write", "--profiles-dir", profiles_dir,
                "--transit-subnet", TRANSIT, "--model", model], timeout=120)
    steps.append(("profiles.py --write", proc.returncode, proc.stdout + proc.stderr))
    rendered = {}
    if proc.returncode != 0:
        return deploy_copy, rendered, steps
    for variant in variants:
        proc = run([PYTHON, os.path.join(deploy_copy, "render.py"), variant, "--write"], timeout=120)
        steps.append(("render.py %s --write" % variant, proc.returncode, proc.stdout + proc.stderr))
        rendered[variant] = os.path.join(deploy_copy, "compose.vpn.yml" if variant == "with-vpn" else "compose.vpn.panel.yml")
    return deploy_copy, rendered, steps


def stand_env_text():
    """KEY=VALUE lines of env.stand.example (quotes stripped as Compose and
    bash both do), plus DEVBOX_IMAGE for the panel variant."""
    values = {}
    for line in read(ENV_EXAMPLE).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'\"")
    values.setdefault("DEVBOX_IMAGE", "g9s-devbox:p2-local")
    return "".join("%s=%s\n" % (key, value) for key, value in sorted(values.items()))


def compose_config(files, directory, project="g9s-p3v-stand"):
    """(document | None, reason | None) of `docker compose config --format json`
    over the stand files with the environment of env.stand.example."""
    if DOCKER is None:
        return None, "environment: docker CLI not found"
    os.makedirs(directory, exist_ok=True)
    env_path = os.path.join(directory, "stand.env")
    write_text(env_path, stand_env_text())
    command = [DOCKER, "compose", "-p", project, "--env-file", env_path]
    for path in files:
        command += ["-f", path]
    command += ["config", "--format", "json"]
    try:
        proc = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, timeout=240)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "environment: docker compose config could not run: %s" % exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")
        if re.search(r"cannot connect to the docker daemon|error during connect|is the docker daemon running", err, re.I):
            return None, "environment: docker compose config could not reach the daemon: %s" % one_line(err[-200:])
        return None, "the Compose client rejected the stand files: rc=%s %s" % (proc.returncode, one_line(err[-300:]))
    try:
        return json.loads(proc.stdout.decode("utf-8")), None
    except ValueError as exc:
        return None, "environment: docker compose config printed no JSON: %s" % exc
# ---- the terminal helper ------------------------------------------------------------

TERM_CHILD = 'printf "OTP for x: "; IFS= read -r line; printf "\\ngot:%s\\n" "$line"; sleep 3; printf "after\\n"'
TERM_CHILD_QUIET = 'stty -echo 2>/dev/null; printf "OTP for x: "; IFS= read -r line; printf "\\ngot:%s\\n" "$line"'
TERM_CHILD_ECHO = 'printf "OTP for x: "; IFS= read -r line; printf "\\ngot:%s\\n" "$line"'
TERM_CHILD_LONG = 'printf "OTP for x: "; IFS= read -r line; printf "\\ngot:%s\\n" "$line"; sleep 30; printf "never\\n"'
TERM_CHILD_SILENT = 'stty -echo 2>/dev/null; printf "OTP for x: "; IFS= read -r line; printf "\\nread\\n"'
TERM_CHILD_NOPROMPT = 'printf "Something else: "; IFS= read -r line; printf "\\ngot:%s\\n" "$line"'


def run_term(path, code, child, extra=None, prompt="OTP for x: ", window=20, timeout=40):
    """(rc, stdout, stderr) of the helper over a bash child."""
    env = {key: value for key, value in os.environ.items() if not key.endswith("_OTP_CODE")}
    env["STAND_OTP_CODE"] = code
    argv = [PYTHON, path, "--prompt", prompt, "--window", str(window)] + (extra or []) + ["--cmd", child]
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def test_term(h, tmp):
    rc, out, err = run_term(TERM, SYNTHETIC_CODE, TERM_CHILD)
    h.check("term-types-the-code", rc == 0 and "got:%s" % SYNTHETIC_CODE in out, "rc=%s out=%r err=%r" % (rc, out[-120:], err))
    h.check("term-code-after-the-prompt", 0 <= out.find("OTP for x: ") < out.find(SYNTHETIC_CODE),
            "the echo of the code does not follow the prompt: %r" % out)
    rc, out, _err = run_term(TERM, "", TERM_CHILD)
    h.check("term-empty-code-is-an-empty-line", rc == 0 and "got:" in out and SYNTHETIC_CODE not in out, repr(out))
    rc, out, err = run_term(TERM, SYNTHETIC_CODE, TERM_CHILD_NOPROMPT, extra=["--prompt-timeout", "2"], window=12)
    h.check("term-no-prompt-nothing-typed", rc == 4 and "got:" not in out and "prompt did not appear" in err, "rc=%s out=%r" % (rc, out))
    rc, out, err = run_term(TERM, SYNTHETIC_CODE, "sleep 30", prompt="never: ", extra=["--prompt-timeout", "30"], window=2)
    h.check("term-window-stops-the-command", rc == 5 and "window of 2" in err, "rc=%s err=%r" % (rc, err))
    rc, out, err = run_term(TERM, SYNTHETIC_CODE, TERM_CHILD_LONG, extra=["--close-after-code", "2"], window=12)
    h.check("term-close-after-code", rc == 3 and "got:%s" % SYNTHETIC_CODE in out and "never" not in out and "closing the terminal" in err,
            "rc=%s out=%r err=%r" % (rc, out, err))
    rc, out, _err = run_term(TERM, SYNTHETIC_CODE, TERM_CHILD_SILENT)
    h.check("term-never-prints-the-code-itself", rc == 0 and SYNTHETIC_CODE not in out and "read" in out,
            "the helper printed the code although the terminal had no echo and the child prints nothing: %r" % out)
    proc = subprocess.run([PYTHON, TERM, "--prompt", "x: ", "--cmd", "true", "--", "true"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    h.check("term-one-of-cmd-or-argv", proc.returncode == 2 and "exactly one" in proc.stderr, repr(proc.stderr))
    proc = subprocess.run([PYTHON, TERM, "--prompt", "x: ", "--", "bash", "-c", "exit 7"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    h.equal("term-argv-form-exit-code", proc.returncode, 7)
    tree = ast.parse(read(TERM))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    h.check("pin-term-stdlib-only", imported <= {"argparse", "errno", "os", "pty", "select", "signal", "subprocess", "sys",
                                                 "time", "fcntl", "termios"}, "imports beyond the helper's needs: %s" % sorted(imported))
    h.check("pin-term-code-from-environment", 'os.environ.get(args.code_env, "")' in read(TERM) and "sys.argv" not in read(TERM).replace(
        "parse_args(argv)", ""), "the code is not read from the named environment variable")
    # Mutations: each control must go red on a broken copy.
    mutated = os.path.join(tmp, "term-mutated.py")
    write_text(mutated, read(TERM).replace("    os.close(slave)\n",
                                           '    os.close(slave)\n    os.write(master, code.encode("utf-8") + b"\\n")\n', 1))
    rc, out, _err = run_term(mutated, SYNTHETIC_CODE, TERM_CHILD_ECHO, window=12)
    h.mutation("term-code-before-prompt", lambda: out.find(SYNTHETIC_CODE) < out.find("OTP for x: "))
    write_text(mutated, read(TERM).replace("                sent_at = time.monotonic()\n",
                                           "                sent_at = time.monotonic()\n                print(code)\n", 1))
    rc, out, _err = run_term(mutated, SYNTHETIC_CODE, TERM_CHILD_SILENT)
    h.mutation("term-prints-the-code", lambda: SYNTHETIC_CODE in out)
    write_text(mutated, read(TERM).replace("if sent_at is None and time.monotonic() - started >= args.prompt_timeout:", "if False:", 1))
    rc, out, _err = run_term(mutated, SYNTHETIC_CODE, TERM_CHILD_NOPROMPT, extra=["--prompt-timeout", "2"], window=6)
    h.mutation("term-no-prompt-timeout", lambda: rc != 4)


# ---- the panel helper on a double ---------------------------------------------------

def shlex_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def degraded_row(unhealthy):
    return {"project_name": "g9s-p3v-stand",
            "verdict": {"sync": "in-sync", "health": "degraded", "reason": "container_unhealthy"},
            "apply_state": {"status": "applied"},
            "containers": [{"service": "devbox", "state": "running", "health": "healthy"}] + [
                {"service": name, "state": "running", "health": "unhealthy"} for name in unhealthy]}


class PanelDouble(object):
    """A scripted panel: records every request (method, path, headers, body)
    and answers the codes and bodies of the measured facts
    (67-a2-integration-notes.md, "Панель: факты API")."""

    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()
        self.row = {"project_name": "g9s-p3v-stand", "verdict": {"sync": "pending", "health": "applying", "reason": "echo_pending"},
                    "apply_state": {"status": None}, "containers": None}
        self.config = {"envs": {"DEVBOX_UID": {"value": "1000"}}, "files": {"samba.yml": {"value": "x"}}}
        double = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, status, obj):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    return {"_raw": raw.decode("utf-8", "replace")}

            def do_GET(self):
                with double.lock:
                    double.requests.append(("GET", self.path, dict(self.headers), None))
                if self.path == "/admin/nodes/node-1?expand=containers":
                    return self._send(200, {"containers": [{"project_name": "other", "verdict": {}}, double.row]})
                if self.path == "/admin/nodes/node-1":
                    return self._send(200, {"id": "node-1"})
                if self.path == "/admin/nodes/node-1/projects/g9s-p3v-stand/config":
                    return self._send(200, double.config)
                return self._send(404, {"detail": "not found", "code": None})

            def do_POST(self):
                body = self._read()
                with double.lock:
                    double.requests.append(("POST", self.path, dict(self.headers), body))
                if self.path == "/admin/deployment-configs":
                    return self._send(201, {"detail": None, "code": None})
                if self.path == "/admin/nodes/node-1/projects":
                    return self._send(201, {"detail": None, "code": None})
                if self.path.endswith(":configure"):
                    if isinstance(body, dict):
                        double.config = {"envs": {k: {"value": "v"} for k in (body.get("envs") or {})},
                                         "files": {k: {"value": "v"} for k in (body.get("files") or {})}}
                    return self._send(200, {"detail": None, "code": None, "version": 3, "warnings": [], "deferred": None})
                if self.path.endswith(":deploy"):
                    if double.config.get("files", {}).get("vpn-manifest-corp1") is None:
                        return self._send(422, {"detail": "required keys without a value", "code": "required_missing"})
                    double.row = degraded_row(["vpn-corp2"])
                    return self._send(201, {"detail": None, "code": None, "version": 3, "warnings": [], "deferred": False})
                if self.path.endswith(":restart"):
                    workload = (body or {}).get("workload")
                    double.row = degraded_row(["vpn-corp2"] if workload == "devbox" else ["vpn-corp2", "vpn-corp1"])
                    return self._send(200, {"workload": workload, "new_epoch": 2, "restart_event_id": "r1"})
                return self._send(404, {"detail": "not found", "code": None})

            def do_PATCH(self):
                body = self._read()
                with double.lock:
                    double.requests.append(("PATCH", self.path, dict(self.headers), body))
                return self._send(200, {"detail": None, "code": None})

            def do_DELETE(self):
                with double.lock:
                    double.requests.append(("DELETE", self.path, dict(self.headers), None))
                if self.path == "/admin/nodes/node-1/projects/g9s-p3v-stand":
                    double.row = {"project_name": "g9s-p3v-stand", "verdict": {"sync": "none", "health": "none", "reason": "no-row"},
                                  "apply_state": {"status": "none"}, "containers": []}
                    return self._send(200, {"detail": None, "code": None})
                if self.path == "/admin/deployment-configs/g9s-p3v-stand":
                    return self._send(204, {})
                return self._send(409, {"detail": "project active", "code": "project_active"})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def url(self):
        return "http://127.0.0.1:%d" % self.port

    def close(self):
        self.server.shutdown()
        self.server.server_close()


_DOUBLE = None
_TOKEN_FILE = None
_TOKEN_VALUE = "stand-token-" + SYNTHETIC_CODE


def run_panel(tmp, body):
    """(rc, stdout, stderr) of one use of panel.sh over the double; the row and
    the configuration of the double start in the pending state."""
    global _DOUBLE, _TOKEN_FILE
    if _DOUBLE is None:
        _DOUBLE = PanelDouble()
        _TOKEN_FILE = os.path.join(tmp, "admin-token")
        write_text(_TOKEN_FILE, _TOKEN_VALUE + "\n")
        os.chmod(_TOKEN_FILE, 0o600)
    _DOUBLE.row = {"project_name": "g9s-p3v-stand", "verdict": {"sync": "pending", "health": "applying", "reason": "echo_pending"},
                   "apply_state": {"status": None}, "containers": None}
    _DOUBLE.config = {"envs": {"DEVBOX_UID": {"value": "1000"}}, "files": {"samba.yml": {"value": "x"}}}
    with _DOUBLE.lock:
        _DOUBLE.requests = []
    script = """set -u
PANEL_URL=%s; CACERT=/dev/null; TOKEN_FILE=%s; RESOLVE=''; NODE_ID=node-1; PROJECT=g9s-p3v-stand
source %s
panel_init || exit 2
%s
rc=$?
panel_fini
exit $rc
""" % (shlex_quote(_DOUBLE.url()), shlex_quote(_TOKEN_FILE), shlex_quote(PANEL), body)
    proc = subprocess.run([BASH, "-c", script], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=120, cwd=tmp)
    return proc.returncode, proc.stdout, proc.stderr


def test_panel(h, tmp):
    template = os.path.join(tmp, "template.yml")
    write_text(template, "services: {}\n")
    envfile = os.path.join(tmp, "row.env")
    write_text(envfile, "DEVBOX_UID=1000\n# a comment\nSTAND_ONLY=key=value\n")
    authfile = os.path.join(tmp, "auth")
    write_text(authfile, "u\np\n")
    manifest = os.path.join(tmp, "manifest.json")
    write_text(manifest, '{"files": {"vpn-manifest-corp1": {"value": "id: corp1\\n"}}}\n')
    body = """
panel_call 201 create_project %s home || exit 10
panel_call 201 assign || exit 11
panel_call 422 deploy || exit 12
panel_call 200 configure_row %s samba.yml=%s bootstrap.json=%s:invisible || exit 13
panel_call 200 configure %s || exit 14
panel_call 201 deploy || exit 15
wait_applied 3 || exit 16
wait_applied_degraded 5 vpn-corp2 || exit 17
row_unhealthy | grep -qx 'vpn-corp2:running/unhealthy' || exit 18
panel_call 200 restart_service devbox || exit 19
wait_applied_degraded 5 vpn-corp2 || exit 20
panel_call 200 remove_from_node || exit 21
panel_call 204 delete_project || exit 22
echo done
""" % (shlex_quote(template), shlex_quote(envfile), shlex_quote(authfile), shlex_quote(authfile), shlex_quote(manifest))
    rc, out, err = run_panel(tmp, body)
    h.check("panel-double-sequence", rc == 0 and out.rstrip().endswith("done"), "rc=%s out=%r err=%r" % (rc, out[-500:], err[-500:]))
    requests = list(_DOUBLE.requests)
    methods = [(method, path) for method, path, _headers, _body in requests]
    h.check("panel-double-calls-the-api", all(call in methods for call in [
        ("POST", "/admin/deployment-configs"), ("POST", "/admin/nodes/node-1/projects"),
        ("POST", "/admin/nodes/node-1/projects/g9s-p3v-stand:configure"), ("POST", "/admin/nodes/node-1/projects/g9s-p3v-stand:deploy"),
        ("POST", "/admin/nodes/node-1/projects/g9s-p3v-stand:restart"), ("DELETE", "/admin/nodes/node-1/projects/g9s-p3v-stand"),
        ("DELETE", "/admin/deployment-configs/g9s-p3v-stand"), ("GET", "/admin/nodes/node-1?expand=containers")]), repr(methods[:14]))
    h.check("panel-double-token-in-every-header", requests and all(headers.get("Authorization") == "Bearer " + _TOKEN_VALUE
                                                               for _m, _p, headers, _b in requests), "a request without the bearer header")
    h.check("panel-double-token-in-no-argument", _TOKEN_VALUE not in body and _TOKEN_VALUE not in out and _TOKEN_VALUE not in err,
            "the token appeared in the script or in the output")
    created = [b for m, p, _h, b in requests if m == "POST" and p == "/admin/deployment-configs"][0]
    h.check("panel-double-create-body", created.get("project_name") == "g9s-p3v-stand" and created.get("namespaces") == ["home"]
            and created.get("project_type") == "docker-compose" and created.get("promote_mode") == "manual"
            and created.get("compose_template") == "services: {}\n", repr(created))
    configured = [b for m, p, _h, b in requests if m == "POST" and p.endswith(":configure")][0]
    h.check("panel-double-configure-row-body", configured["envs"] == {"DEVBOX_UID": {"value": "1000"}, "STAND_ONLY": {"value": "key=value"}}
            and configured["files"]["samba.yml"] == {"value": "u\np\n", "visibility": "invisible"}
            and configured["files"]["bootstrap.json"]["visibility"] == "invisible", repr(configured))
    restart = [b for m, p, _h, b in requests if m == "POST" and p.endswith(":restart")][0]
    h.equal("panel-double-restart-body", restart, {"workload": "devbox"})
    deploy = [b for m, p, _h, b in requests if m == "POST" and p.endswith(":deploy")]
    h.check("panel-double-deploy-body-empty-object", deploy and all(b == {} for b in deploy), repr(deploy))
    h.check("panel-double-patch-and-config", ("PATCH", "/admin/deployment-configs/g9s-p3v-stand") not in methods, "an unexpected PATCH")
    # The waits refuse a row that is not the expected one; row_field reads one field.
    rc, out, err = run_panel(tmp, "panel_call 200 configure %s >/dev/null && panel_call 201 deploy >/dev/null && panel_call 200 restart_service vpn-corp1 >/dev/null; "
                                  "wait_applied_degraded 2 vpn-corp2 && exit 0 || exit 7" % shlex_quote(manifest))
    h.check("panel-double-wait-refuses-another-row", rc == 7, "rc=%s out=%r" % (rc, out[-300:]))
    rc, out, err = run_panel(tmp, "row | row_field \"r['verdict']['reason']\" | grep -qx echo_pending && echo field-ok")
    h.check("panel-double-row-field", rc == 0 and "field-ok" in out, "rc=%s out=%r err=%r" % (rc, out, err))
    rc, out, err = run_panel(tmp, "panel_call 200 patch_template %s" % shlex_quote(template))
    h.check("panel-double-patch-template", rc == 0 and ("PATCH", "/admin/deployment-configs/g9s-p3v-stand") in
            [(m, p) for m, p, _h, _b in _DOUBLE.requests]
            and [b for m, p, _h, b in _DOUBLE.requests if m == "PATCH"][0] == {"compose_template": "services: {}\n"}, repr(out))
    # The curl configuration: private directory, mode 0600, gone after panel_fini.
    probe = """
panel_init
work=$WORK
stat -c '%a' "$work" 2>/dev/null || stat -f '%Lp' "$work"
stat -c '%a' "$work/curl.cfg" 2>/dev/null || stat -f '%Lp' "$work/curl.cfg"
grep -c 'Authorization: Bearer' "$work/curl.cfg"
grep -c 'header = "Content-Type: application/json"' "$work/curl.cfg"
panel_fini
[ -e "$work" ] && echo kept || echo removed
"""
    rc, out, err = run_panel(tmp, probe)
    lines = [line for line in out.splitlines() if line.strip()]
    h.check("panel-curl-config-private", rc == 0 and lines == ["700", "600", "1", "1", "removed"], "rc=%s lines=%r err=%r" % (rc, lines, err))
    # Static pins: the token never an argument of curl; the panel name resolves through --resolve; the functions exist; nothing real is named.
    text = read(PANEL)

    def token_pin(source):
        return ('-K "$WORK/curl.cfg"' in source and 'header = "Authorization: Bearer %s"\\n' in source
                and "-H " not in source and "$(cat" not in source)
    h.check("pin-panel-token-via-config", token_pin(text), "the token reaches curl otherwise than through -K")
    h.check("pin-panel-resolve", '[ -n "$RESOLVE" ] && extra=(--resolve "$RESOLVE")' in text, "--resolve of the panel name is missing")
    h.check("pin-panel-functions", all(re.search(r"^%s\(\)" % name, text, re.M) for name in PANEL_FUNCTIONS), "an API function is missing")
    h.check("pin-panel-generic", re.search(r"https?://(?!<)", text) is None and not re.search(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", text)
            and not re.search(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|dev|local|internal)\b".replace(REGISTRY, ""), text.replace(REGISTRY, "")),
            "the helper names an address, a node identifier or a park")
    # Mutations on a copy of the helper.
    copy_path = os.path.join(tmp, "panel-mutated.sh")
    write_text(copy_path, text.replace('-K "$WORK/curl.cfg"', '-H "Authorization: Bearer $(cat "$TOKEN_FILE")"', 1))
    h.mutation("panel-token-in-argument", lambda: not token_pin(read(copy_path)))
    write_text(copy_path, re.sub(r"^restart_service\(\).*", "", text, count=1, flags=re.M))
    h.mutation("panel-function-removed", lambda: not all(re.search(r"^%s\(\)" % name, read(copy_path), re.M) for name in PANEL_FUNCTIONS))
    write_text(copy_path, text + "\n# node 0829fe8a-0edc-4a52-810b-c8ba5bb942c9\n")
    h.mutation("panel-node-identifier", lambda: re.search(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", read(copy_path)) is not None)


# ---- files, README, env, allowlist, runner -------------------------------------------

def test_files(h, tmp):
    files = stand_files()
    names = [name for name, _text in files]
    for required in ("README.md", "compose.stand.yml", "env.stand.example", "profiles/corp1.yaml", "profiles/corp2.yaml",
                     "extra/corp3.yaml", "credentials/corpcred.yaml", "credentials/corpcred.conf", "panel/panel.sh", "panel/image-refs.sh",
                     "scenarios/_lib.sh", "scenarios/_otp_term.py"):
        h.check("pin-stand-file-" + required, required in names, "missing")
    h.check("pin-stand-ignore-the-operator-inputs", not any(name.startswith(".env") for name in names), "an operator input entered the tree")
    h.equal("scenarios-form-and-registry", scenario_findings(SCENARIOS), [])
    copy_dir = os.path.join(tmp, "scenarios-copy")
    shutil.copytree(SCENARIOS, copy_dir)
    os.remove(os.path.join(copy_dir, "S-M20-C4.sh"))
    h.mutation("scenario-file-removed", lambda: any("no scenario file" in f for _n, f in scenario_findings(copy_dir)))
    shutil.copytree(SCENARIOS, copy_dir + "2")
    with open(os.path.join(copy_dir + "2", "S-M15-B5.sh"), "w", encoding="utf-8") as handle:
        handle.write("#!/bin/bash\n")
    h.mutation("scenario-outside-the-registry", lambda: any("not in the registry" in f for _n, f in scenario_findings(copy_dir + "2")))
    shutil.copytree(SCENARIOS, copy_dir + "3")
    converged = os.path.join(copy_dir + "3", "S-M14-05.sh")
    write_text(converged, read(converged).replace("wait_applied_degraded 300 vpn-corp2", "wait_converged 300 vpn-corp2"))
    h.mutation("scenario-converged-without-the-code", lambda: any("without a code" in f for _n, f in scenario_findings(copy_dir + "3")))
    scenario_texts = [(name, text) for name, text in files if re.match(r"scenarios/S-M\d\d-.*\.sh$", name)]
    h.equal("scenarios-verdicts-of-the-client", verdict_findings(scenario_texts), [])
    h.mutation("scenario-foreign-verdict", lambda: verdict_findings([("x", 'verdict_in "$1" SUCCESS')]) != [])
    h.mutation("scenario-foreign-reason", lambda: verdict_findings([("x", 'verdict_in "$1" NOT_READY whatever')]) != [])
    shells = [os.path.join(STAND, name) for name, _text in files if name.endswith(".sh")]
    problems = shell_syntax(shells)
    if problems is None:
        h.not_proven("stand-shell-syntax", "bash is not on this host")
    else:
        h.equal("stand-shell-syntax", problems, [])
    # The kill-switch listing step the manager asked for (65 section 1, S-M14-P1): the real listing is taken and the control-port rule compared.
    p1 = read(os.path.join(SCENARIOS, "S-M14-P1.sh"))
    h.check("scenario-S-M14-P1-killswitch-listing", "nft list table inet g9s_ks" in p1 and "killswitch-corp1.listing.nft" in p1
            and "tcp dport 9900" in p1 and "exactly one rule names the control port" in p1,
            "the real listing of the sidecar kill-switch is not taken and compared")
    # README: host-prep without --project and without the retired unit options; the code by g9s-vpn on a terminal only.
    readme = read(README)
    hostprep = re.findall(r"host-prep\.sh[^\n]*(?:\\\n[^\n]*)*", readme)
    h.check("readme-hostprep-calls-present", len(hostprep) >= 4, repr(hostprep))
    h.check("readme-hostprep-no-project", all("--project" not in call for call in hostprep), repr(hostprep))
    h.check("readme-hostprep-usage-only-path-uid-gid-vpn", all(re.search(r"--path \S+ --uid \d+ --gid \d+", call)
                                                             and not re.search(r"--compose-dir|--env-file|--health-timeout|--vpn-revoke", call)
                                                             for call in hostprep), repr(hostprep))
    h.check("stand-names-no-removed-helper", not any("vpn-otp" in text for _name, text in files),
            "the name of the removed OTP helper is still in the stand files")
    h.mutation("stand-removed-helper-named", lambda: any("vpn-otp" in text for _name, text in
                                                       stand_files() + [("copy", "run vpn-otp instead")]))
    h.check("readme-code-by-g9s-vpn", "g9s-vpn connect corp2" in readme and "docker exec -it" in readme
            and "_otp_term.py" in readme, "the way of entering the code is not named")
    h.check("readme-scenario-table", all(name in readme for name in SCENARIO_NAMES) and "S-M15-B5" in readme,
            "a scenario is missing from the table")
    # env.stand.example: the parameters of both deliveries, digest forms, no real value, no retired option.
    env = read(ENV_EXAMPLE)
    for key in ("PANEL_URL", "PANEL_CACERT", "PANEL_TOKEN_FILE", "PANEL_RESOLVE", "PANEL_NODE_ID", "PANEL_NAMESPACE", "STAND_DELIVERY",
                "STAND_PROJECT", "STAND_PA_HOST_PATH", "STAND_PA_TEMPLATE", "STAND_PA_TEMPLATE_ABC", "STAND_PA_TEMPLATE_ABCRED",
                "STAND_PA_DEVBOX_IMAGE", "STAND_PA_CRED_AUTH", "STAND_OTP_CODE", "STAND_EVIDENCE", "DOCKER", "VPN_CORPCRED_IMAGE"):
        h.check("env-example-has-" + key, re.search(r"^%s=" % key, env, re.M) is not None, "missing")
    images = re.findall(r"^STAND_PA_[A-Z0-9_]+IMAGE='([^']+)'$", env, re.M)
    h.check("env-example-images-by-digest", len(images) >= 5 and all(re.search(r"@sha256:<64 hex>$", value) for value in images), repr(images))
    h.check("env-example-panel-url-placeholder", re.search(r"^PANEL_URL=https://[a-z0-9.-]+\.(example|invalid)$", env, re.M) is not None, "")
    h.check("env-example-no-unit-option", "--project" not in env and "--health-timeout" not in env, "a retired option of host-prep is named")
    # The example parses as bash (the scenarios source its copy) and as a Compose env file.
    env_copy = os.path.join(tmp, "env.stand")
    shutil.copy(ENV_EXAMPLE, env_copy)
    proc = subprocess.run([BASH, "-c", "set -u; . %s; echo \"$STAND_PROJECT ${STAND_PA_TEMPLATE:+set} ${STAND_OTP_CODE:+set}\"" % shlex_quote(env_copy)],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    h.check("env-example-sources-in-bash", proc.returncode == 0 and proc.stdout.startswith("g9s-p3v-stand set set"), repr(proc.stdout + proc.stderr))
    # _lib.sh: the result line, the step lines, the evidence outside the repository, the code on a terminal only.
    lib = read(LIB)
    for needle in ('RESULT $verdict $SCEN_NAME', 'STEP ok $SCEN_STEPS: $2', 'STEP FAIL $SCEN_STEPS: $2', "PRECONDITION FAILED",
                   'STAND_EVIDENCE=${STAND_EVIDENCE:-/tmp/', "trap scenario_finish EXIT", "STEP NOT PROVEN"):
        h.check("pin-lib-has-" + needle[:36].replace(" ", "-").replace("$", ""), needle in lib, needle)
    h.check("pin-lib-code-on-a-terminal", 'python3 "$SCENARIOS/_otp_term.py" --prompt "OTP for $p: "' in lib
            and "$D exec -i -t" in lib and not re.search(r"printf[^\n]*\"\$code\"[^\n]*\|\s*\\\$D exec -i ", lib), "the code does not go through the terminal helper")
    h.check("pin-lib-node-stdin-guard", "</dev/null" in lib and "bash -s" in lib, "a node script could eat its own text through stdin")
    # The allowlist keeps its form and names the two entries known before the stand.
    allow = [line for line in read(ALLOWLIST).splitlines() if line.strip() and not line.startswith("#")]
    entries = [line.split("#", 1)[0].strip() for line in allow]
    h.check("allowlist-form", all(re.search(r"^[a-z0-9_]+:\S+.*  # \S", line) for line in allow), repr(allow[:3]))
    h.check("allowlist-sorted-unique", entries == sorted(entries) and len(set(entries)) == len(entries), "not sorted or duplicated")
    h.check("allowlist-names-the-stand-entries", any(e.startswith("g_client:devbox-image-build-and-smoke") for e in entries),
            "the entry known before the stand is missing")
    h.check("allowlist-no-removed-helper", not any("vpn-otp" in e for e in entries), "an entry names the removed helper")
    # The runner discovers the three new modules by name: no registration needed.
    spec = importlib.util.spec_from_file_location("test_p3v_runner", RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    here = os.path.join(REPO_ROOT, "tests", "p3v")
    h.equal("runner-codes-of-h", runner.package_codes(os.path.join(here, "test_h_stand.py")), ("h", "h_stand"))
    h.equal("runner-only-h", runner.discover("h"), [os.path.join(here, "test_h_stand.py")])
    h.equal("runner-only-g", [os.path.basename(p) for p in runner.discover("g")], ["test_g_client.py"])
    h.equal("runner-only-p", [os.path.basename(p) for p in runner.discover("p")], ["test_p_panel_push.py"])
    # Public hygiene over everything the stand commits, with three mutations.
    findings = hygiene_findings(files)
    h.equal("hygiene-stand", findings, [])
    h.mutation("hygiene-public-address", lambda: hygiene_findings([("copy", readme + "\n# resolver 8.8.8.8\n")]) != [])
    h.mutation("hygiene-profile-outside-the-set", lambda: any("profile name" in f for f in hygiene_findings([("copy", lib + "\n# vpn-corp9\n")])))
    h.mutation("hygiene-client-contour-token", lambda: any("client contour" in f for f in hygiene_findings([("copy", "# see sample-account\n")])))


def test_profiles(h, tmp):
    if yaml is None:
        h.not_proven("stand-profiles", "PyYAML is not importable (%s); the validator and the generator need it" % YAML_REASON)
        return
    repo_files = [os.path.join(DEPLOY, name) for name in ("compose.model.yml", "compose.vpn.yml", "compose.vpn.panel.yml", "compose.yml", "compose.panel.yml")]
    before = {path: read_bytes(path) for path in repo_files}
    findings, profiles = profile_findings()
    h.equal("stand-profiles-static", findings, [])
    bad_dir = os.path.join(tmp, "overlap")
    os.makedirs(bad_dir)
    bad = copy.deepcopy(profiles)
    bad["corp1"]["networks"]["proxy"]["subnet"] = "100.100.1.0/24"
    for pid, doc in bad.items():
        with open(os.path.join(bad_dir, pid + ".yaml"), "w", encoding="utf-8") as handle:
            yaml.safe_dump(doc, handle)
    h.mutation("stand-profile-overlap-detected",
               lambda: any("overlaps the working installation" in f for f in profile_findings(bad_dir, bad_dir)[0]))
    for label, source_dir, sources in (("profiles", EXTRA, []), ("with-corp3", EXTRA, ["corp3.yaml"]),
                                        ("with-corpcred", CREDENTIALS, ["corpcred.yaml"])):
        directory = os.path.join(tmp, "set-" + label)
        shutil.copytree(PROFILES, directory)
        for extra in sources:
            shutil.copy(os.path.join(source_dir, extra), directory)
        rc, out = validator(directory)
        h.check("stand-set-validates-" + label, rc == 0 and out.startswith("bundle:") and "\nOK " in out, "rc=%s %s" % (rc, one_line(out)))
    # V043 / V044 are alive on the stand set: the control point is shared with nobody.
    for code, mutate in (("V043", lambda doc: doc["canary"].update({"host": doc["listener"]["address"], "port": 9900})),
                         ("V044", lambda doc: doc["listener"].update({"port": 9900}))):
        directory = os.path.join(tmp, "ctl-" + code)
        shutil.copytree(PROFILES, directory)
        doc = load_profile(os.path.join(directory, "corp2.yaml"))
        mutate(doc)
        with open(os.path.join(directory, "corp2.yaml"), "w", encoding="utf-8") as handle:
            yaml.safe_dump(doc, handle)
        rc, out = validator(directory)
        h.check("stand-set-refuses-" + code, rc == 1 and ("corp2: %s " % code) in out, "rc=%s %s" % (rc, one_line(out)))
    # The generator and the renderer accept the stand set in a copy of deploy/; the repository files are untouched.
    deploy_copy, rendered, steps = generated_copy(os.path.join(tmp, "gen"), PROFILES, ["with-vpn", "with-vpn-panel"])
    h.check("stand-set-generates", all(rc == 0 for _step, rc, _out in steps) and len(rendered) == 2
            and all(os.path.exists(path) for path in rendered.values()),
            "; ".join("%s rc=%s %s" % (step, rc, one_line(out[-200:])) for step, rc, out in steps))
    if len(rendered) == 2:
        for variant, path in rendered.items():
            doc = yaml.safe_load(read(path))
            envs, file_keys = doc["x-g9s-config"]["envs"], doc["x-g9s-config"]["files"]
            h.check("stand-generated-" + variant + "-image-keys", "VPN_CORP1_IMAGE" in envs and "VPN_CORP2_IMAGE" in envs
                    and "VPN_CORP3_IMAGE" not in envs and "VPN_CORPCRED_IMAGE" not in envs, repr(sorted(envs)))
            h.equal("stand-generated-" + variant + "-file-keys", sorted(k for k in file_keys if k.startswith("vpn-")),
                    ["vpn-manifest-corp1", "vpn-manifest-corp2"] if variant == "with-vpn-panel" else [])
            h.check("stand-generated-" + variant + "-route-init-keeper", doc["services"]["route-init"]["command"] == ["keep"]
                    and doc["services"]["route-init"]["restart"] == "unless-stopped", "route-init is not the permanent keeper")
            h.check("stand-generated-" + variant + "-sidecars-without-tty",
                    all("stdin_open" not in doc["services"][s] and "tty" not in doc["services"][s] for s in ("vpn-corp1", "vpn-corp2")),
                    "a sidecar still asks for a tty")
            h.check("stand-generated-" + variant + "-otp-profile-env", doc["services"]["devbox"]["environment"].get("DEVBOX_RUNTIME_ROUTER_IP")
                    == "${VPN_ROUTER_TRANSIT_IP:?VPN_ROUTER_TRANSIT_IP is not set}", "the client configuration input is missing")
        # The Compose client: the local stand set has ZERO published ports; the panel template parses.
        local_doc, reason = compose_config([rendered["with-vpn"], os.path.join(STAND, "compose.stand.yml")], os.path.join(tmp, "cfg-local"))
        if local_doc is None:
            h.not_proven("stand-compose-config-local", reason)
        else:
            ports = sum(len(svc.get("ports") or []) for svc in local_doc["services"].values())
            h.equal("stand-compose-config-zero-published-ports", ports, 0)
            h.equal("stand-compose-config-services", sorted(local_doc["services"]),
                    ["devbox", "route-init", "router", "samba", "sftpgo", "vpn-corp1", "vpn-corp2"])
            bare, reason2 = compose_config([rendered["with-vpn"]], os.path.join(tmp, "cfg-bare"))
            if bare is None:
                h.not_proven("stand-compose-config-without-override", reason2)
            else:
                h.mutation("stand-override-needed", lambda: sum(len(svc.get("ports") or []) for svc in bare["services"].values()) == 3)
        panel_doc, reason = compose_config([rendered["with-vpn-panel"]], os.path.join(tmp, "cfg-panel"), project="g9s-p3v-stand")
        if panel_doc is None:
            h.not_proven("stand-compose-config-panel-template", reason)
        else:
            h.check("stand-compose-config-panel-template", "route-init" in panel_doc["services"]
                    and panel_doc["services"]["route-init"]["command"] == ["keep"], "the panel template of the stand is not a compose file")
            state = [m for m in panel_doc["services"]["route-init"]["volumes"] if m["target"] == "/state"]
            h.check("stand-compose-config-panel-state-bind", len(state) == 1 and (state[0].get("bind") or {}).get("create_host_path") is not False,
                    "the state bind of the panel template is not created by the engine: %r" % (state,))
    h.check("stand-repository-files-untouched-by-probes", all(read_bytes(path) == data for path, data in before.items()),
            "a probe wrote a file of deploy/")


def main():
    h = Harness(MODULE)
    tmp = temp_dir()
    try:
        test_files(h, tmp)
        test_profiles(h, tmp)
        test_term(h, tmp)
        test_panel(h, tmp)
    finally:
        if _DOUBLE is not None:
            _DOUBLE.close()
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
