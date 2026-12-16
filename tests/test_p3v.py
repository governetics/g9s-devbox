#!/usr/bin/env python3
"""g9s-devbox P3V test suite (stdlib only, Python 3.9+).

Runs every ``tests/p3v/test_*.py`` module (sorted by name, or those of one
package selected by ``--only``) as its own process, from the root of the
clone, with the interpreter that runs this runner (``sys.executable``): the
modules import vpnlib (PyYAML, jsonschema) and nothing from each other.

Protocol of a module (tests/p3v/_harness.py produces it): one line per probe
— ``PASS <name>``, ``FAIL <name>: <detail>``, ``NOT PROVEN <name>: <reason>``
— and exactly one final line ``SUMMARY <module> pass=<n> fail=<n>
notproven=<n>``. The runner checks the summary against the counted probe
lines: a module whose marker is missing or disagrees with its own output is
UNPROVEN, never green.

Exit codes, as in the P1-P3 suites: 0 = all green; 1 = at least one failed
probe (or a module that crashed, timed out or exited with another code); 3 =
at least one NOT PROVEN / UNPROVEN and no failure; 2 = the runner itself
cannot run (no module found, nothing selected, an unusable allowlist).

``--not-proven-allowlist FILE`` (the publish gate of the release workflow):
NOT PROVEN stops being a pass by itself. The file lists the reviewed
"not proven" probes as ``<module>:<probe>`` lines (``#`` starts a comment).
With the option every NOT PROVEN of this run must be listed: each one
outside the list prints ``UNEXPECTED NOT PROVEN: <module>:<probe>`` and the
exit code is 1 (a module whose verdict is UNPROVEN — its completion marker
lost or inconsistent — is never listed and fails the same way). Listed
entries not observed as NOT PROVEN in this run (the probe ran on this
platform) print ``ALLOWLIST NOT OBSERVED: <module>:<probe>`` and are no
failure. All NOT PROVEN listed — exit 3, as before. Without the option the
behaviour of the runner is unchanged.
"""

import argparse
import glob
import os
import re
import subprocess
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
MODULE_DIR = os.path.join(TESTS_DIR, "p3v")
DEFAULT_TIMEOUT = 300

SUMMARY_RE = re.compile(r"^SUMMARY (\S+) pass=(\d+) fail=(\d+) notproven=(\d+)\s*$")
LINE_PREFIXES = ("PASS ", "FAIL ", "NOT PROVEN ")
NOT_PROVEN_PREFIX = "NOT PROVEN "
ALLOWLIST_OPTION = "--not-proven-allowlist"


def not_proven_names(out):
    """The probe names of the NOT PROVEN lines of one module's output."""
    names = []
    for line in (out or "").splitlines():
        if line.startswith(NOT_PROVEN_PREFIX):
            names.append(line[len(NOT_PROVEN_PREFIX):].split(": ", 1)[0].rstrip(":"))
    return names


def load_allowlist(path):
    """{module: set(probe names)} of the allowlist file. ValueError when the
    file is missing, unreadable or has a line that is not ``<module>:<probe>``
    (a gate that cannot read its list does not pass)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        raise ValueError("allowlist %s is not readable: %s" % (path, exc))
    entries = {}
    for number, raw in enumerate(lines, 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        module, separator, probe = entry.partition(":")
        module, probe = module.strip(), probe.strip()
        if not separator or not module or not probe:
            raise ValueError("allowlist %s:%d is not '<module>:<probe>': %r" % (path, number, raw))
        entries.setdefault(module, set()).add(probe)
    return entries


def allowlist_findings(observed, entries):
    """``(unexpected, not_observed)``: ``<module>:<probe>`` strings of the
    NOT PROVEN probes outside the allowlist and of its entries that this
    run did not observe as NOT PROVEN."""
    listed = set("%s:%s" % (module, probe) for module, probes in entries.items() for probe in probes)
    seen = set("%s:%s" % (module, probe) for module, probes in observed.items() for probe in probes)
    return sorted(seen - listed), sorted(listed - seen)


def package_codes(path):
    """Names a module answers to: the package code after ``test_`` and the
    full stem without that prefix. ``--only c`` selects test_c_routeinit.py
    alone (a plain substring would also catch test_a2_*.py and test_d_*.py);
    ``--only c_routeinit`` selects the same module."""
    stem = os.path.basename(path)[:-len(".py")]
    if not stem.startswith("test_"):
        return ()
    code = stem[len("test_"):]
    return (code.split("_", 1)[0], code)


def discover(only):
    paths = sorted(glob.glob(os.path.join(MODULE_DIR, "test_*.py")))
    if only:
        paths = [path for path in paths if only in package_codes(path)]
    return paths


def run_module(path, timeout):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        return subprocess.run([sys.executable, path], cwd=REPO_ROOT, env=env,
                              capture_output=True, text=True, timeout=timeout), None
    except subprocess.TimeoutExpired as exc:
        proc = subprocess.CompletedProcess(path, -1, exc.stdout or "", exc.stderr or "")
        return proc, "timeout after %s s" % timeout


def judge(name, proc, timeout_reason):
    """``(verdict, pass, fail, notproven, lines)`` for one module run.

    verdict: PASS, FAIL, NOT PROVEN or UNPROVEN; ``lines`` are the runner's
    own findings to print after the module output."""
    out = proc.stdout or ""
    lines = []
    summary = None
    counted = {"PASS": 0, "FAIL": 0, "NOT PROVEN": 0}
    for line in out.splitlines():
        match = SUMMARY_RE.match(line)
        if match:
            if summary is not None:
                lines.append("two SUMMARY lines from %s" % name)
            summary = match
        for prefix in LINE_PREFIXES:
            if line.startswith(prefix):
                counted[prefix.strip()] += 1
    totals = (0, 0, 0)
    if summary is None:
        lines.append("no SUMMARY line: the completion marker of %s is lost" % name)
    else:
        totals = (int(summary.group(2)), int(summary.group(3)), int(summary.group(4)))
        if summary.group(1) != name:
            lines.append("SUMMARY names module %r, ran %r" % (summary.group(1), name))
        if totals != (counted["PASS"], counted["FAIL"], counted["NOT PROVEN"]):
            lines.append("SUMMARY counts %s differ from the probe lines counted %s"
                         % (totals, (counted["PASS"], counted["FAIL"], counted["NOT PROVEN"])))
    rc = proc.returncode
    if timeout_reason:
        lines.append("%s: %s" % (name, timeout_reason))
        return "FAIL", 0, 1, 0, lines
    if rc == 1 and summary is not None and totals[1] > 0 and totals[1] == counted["FAIL"]:
        return "FAIL", totals[0], totals[1], totals[2], lines
    if rc == 3 and summary is not None and totals[1] == 0 and totals[2] > 0:
        return "NOT PROVEN", totals[0], totals[1], totals[2], lines
    if rc == 0 and summary is not None and totals[1] == 0 and totals[2] == 0:
        return ("PASS" if not lines else "UNPROVEN"), totals[0], 0, 0, lines
    if rc == 3 and summary is not None and totals[1] == 0:
        return "UNPROVEN", totals[0], 0, totals[2], lines
    lines.append("%s: exit code %s with SUMMARY %s (allowed: 0 clean, 1 with failures, 3 with NOT PROVEN and no failure)"
                 % (name, rc, totals if summary else "missing"))
    return ("UNPROVEN" if rc in (0, 3) else "FAIL"), totals[0], (0 if rc in (0, 3) else 1), 0, lines


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the P3V test modules.")
    parser.add_argument("--only", default="", metavar="CODE",
                        help="run only the modules of one package: CODE (c selects "
                             "test_c_*.py) or the module stem (c_routeinit)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="per-module timeout in seconds (default: %(default)s)")
    parser.add_argument(ALLOWLIST_OPTION, default="", metavar="FILE", dest="allowlist",
                        help="the reviewed 'not proven' probes (<module>:<probe> lines, "
                             "'#' comments): every NOT PROVEN of this run must be listed, "
                             "one outside the list prints UNEXPECTED NOT PROVEN and the "
                             "exit code is 1; without the option nothing changes")
    args = parser.parse_args(argv)
    entries = None
    if args.allowlist:
        try:
            entries = load_allowlist(args.allowlist)
        except ValueError as exc:
            sys.stderr.write("P3V suite: %s\n" % exc)
            return 2
    paths = discover(args.only)
    if not paths:
        sys.stderr.write("P3V suite: no test module found in %s%s\n"
                         % (MODULE_DIR, (" matching --only %r" % args.only) if args.only else ""))
        return 2
    passed = failed = notproven = 0
    observed, unproven_modules = {}, []
    for path in paths:
        name = os.path.basename(path)[:-3]
        if name.startswith("test_"):
            name = name[5:]
        proc, timeout_reason = run_module(path, args.timeout)
        verdict, npass, nfail, nnotproven, notes = judge(name, proc, timeout_reason)
        print("=== module %s ===" % name)
        sys.stdout.write(proc.stdout or "")
        if proc.stderr:
            sys.stdout.write(proc.stderr)
        for note in notes:
            print("RUNNER: %s" % note)
        print("MODULE %s: %s rc=%s pass=%d fail=%d notproven=%d"
              % (name, verdict, proc.returncode, npass, nfail, nnotproven))
        observed[name] = not_proven_names(proc.stdout)
        if verdict == "FAIL":
            failed += 1
        elif verdict in ("NOT PROVEN", "UNPROVEN"):
            notproven += 1
            if verdict == "UNPROVEN":
                unproven_modules.append(name)
        else:
            passed += 1
    unexpected, not_observed = [], []
    if entries is not None:
        # An UNPROVEN module has a lost or inconsistent completion marker: its
        # "not proven" has no probe name and can never be in the list.
        unexpected = ["%s:(UNPROVEN module: no named probes to list)" % name
                      for name in unproven_modules]
        outside_list, not_observed = allowlist_findings(observed, entries)
        unexpected += outside_list
        for entry in unexpected:
            print("UNEXPECTED NOT PROVEN: %s" % entry)
        for entry in not_observed:
            print("ALLOWLIST NOT OBSERVED: %s" % entry)
    print("P3V suite: modules=%d passed=%d failed=%d notproven=%d"
          % (len(paths), passed, failed, notproven))
    if entries is not None:
        print("P3V allowlist: file=%s entries=%d unexpected=%d not_observed=%d"
              % (args.allowlist, sum(len(probes) for probes in entries.values()),
                 len(unexpected), len(not_observed)))
    if failed:
        return 1
    if unexpected:
        return 1
    if notproven:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
