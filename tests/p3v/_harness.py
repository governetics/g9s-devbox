"""Shared helpers of the P3V test modules.

Read by every ``tests/p3v/test_*.py``; edited only by the first package. A
module uses it as::

    from _harness import Harness, REPO_ROOT, ...

    def main():
        h = Harness("a1_manifest")
        ...
        return h.finish()

    if __name__ == "__main__":
        sys.exit(main())

Print protocol (one line per probe, consumed by tests/test_p3v.py):
``PASS <name>``, ``FAIL <name>: <detail>``, ``NOT PROVEN <name>: <reason>``,
then ``MUTATIONS executed=<n> rejected=<n>`` and exactly one final line
``SUMMARY <module> pass=<n> fail=<n> notproven=<n>``. Exit code 0 = green,
1 = a probe failed, 3 = NOT PROVEN and no failure — never a silent skip.
"""

import contextlib
import importlib
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS_DIR = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(TESTS_DIR)
VPNLIB_PARENT = os.path.join(REPO_ROOT, "image", "vpn")
DEPLOY_VPN = os.path.join(REPO_ROOT, "deploy", "vpn")
DEPLOY_PROFILES = os.path.join(DEPLOY_VPN, "profiles")
DEPLOY_EXAMPLES = os.path.join(DEPLOY_VPN, "examples")
SCHEMA_PATH = os.path.join(DEPLOY_VPN, "manifest-v1.schema.json")
REQUIREMENTS_PATH = os.path.join(DEPLOY_VPN, "requirements.txt")
VALIDATE_PY = os.path.join(DEPLOY_VPN, "validate.py")
FIXTURES = os.path.join(TESTS_DIR, "fixtures", "p3v")
PYTHON = sys.executable

# No bytecode cache may appear in the repository tree.
sys.dont_write_bytecode = True


def read(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def write_text(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_bytes(path, data):
    with open(path, "wb") as handle:
        handle.write(data)


def run(cmd, cwd=None, timeout=120, env=None):
    """Run a command, capture stdout/stderr as text; never raises on a
    non-zero exit (the caller reads ``returncode``)."""
    return subprocess.run(cmd, cwd=cwd or REPO_ROOT, capture_output=True, text=True,
                          timeout=timeout, env=env)


def one_line(text):
    return " ".join(str(text).split())


def load_vpnlib(harness=None):
    """The ``vpnlib`` package by path, or None when its third-party stack is
    not importable (then the caller reports NOT PROVEN with ``reason``)."""
    if VPNLIB_PARENT not in sys.path:
        sys.path.insert(0, VPNLIB_PARENT)
    try:
        return importlib.import_module("vpnlib")
    except ImportError as exc:
        if harness is not None:
            harness.not_proven("vpnlib-import", LIBRARY_REASON % exc)
        return None


LIBRARY_REASON = ("vpnlib needs PyYAML and jsonschema (%s); run the suite with the "
                  "interpreter of the isolated environment /tmp/research-p3v-venv/bin/python")


def temp_dir():
    return tempfile.mkdtemp(prefix="p3v-")


@contextlib.contextmanager
def mutated_file(source, old, new, directory):
    """A copy of ``source`` in ``directory`` with ``old`` replaced by ``new``
    (the first occurrence); yields the copy's path. Raises ValueError when
    ``old`` is not in the source — a mutation that did not apply is not a
    mutation."""
    text = read(source)
    if old not in text:
        raise ValueError("mutation target not found in %s: %r" % (source, old))
    target = os.path.join(directory, os.path.basename(source))
    write_text(target, text.replace(old, new, 1))
    yield target


class Harness:
    """Probe accounting of one module."""

    def __init__(self, module):
        self.module = module
        self.passed = 0
        self.failed = 0
        self.not_proven_count = 0
        self.mutations_executed = 0
        self.mutations_rejected = 0

    def ok(self, name):
        self.passed += 1
        print("PASS %s" % name)

    def fail(self, name, detail):
        self.failed += 1
        print("FAIL %s: %s" % (name, one_line(detail)))

    def not_proven(self, name, reason):
        self.not_proven_count += 1
        print("NOT PROVEN %s: %s" % (name, one_line(reason)))

    def check(self, name, condition, detail=""):
        """PASS when ``condition`` is true, FAIL with ``detail`` otherwise;
        returns ``condition``."""
        if condition:
            self.ok(name)
        else:
            self.fail(name, detail or "condition is false")
        return bool(condition)

    def equal(self, name, actual, expected):
        return self.check(name, actual == expected, "expected %r, got %r" % (expected, actual))

    def raises(self, name, exc_type, fn, *args, **kwargs):
        """PASS when ``fn(*args)`` raises ``exc_type`` and returns the
        exception; FAIL (returning None) when it does not."""
        try:
            fn(*args, **kwargs)
        except exc_type as exc:
            self.ok(name)
            return exc
        except Exception as exc:  # another failure is still a failure
            self.fail(name, "raised %r instead of %s" % (exc, exc_type.__name__))
            return None
        self.fail(name, "no %s was raised" % exc_type.__name__)
        return None

    def mutation(self, name, detector):
        """Mutation self-test: ``detector`` returns True when the broken copy
        is recognised. Counts executed and rejected controls; an undetected
        mutation is a FAIL."""
        self.mutations_executed += 1
        try:
            detected = bool(detector())
        except Exception as exc:  # the detector itself broke: not a detection
            detected = False
            self.fail("mutation-%s" % name, "detector raised %r" % (exc,))
            return False
        if detected:
            self.mutations_rejected += 1
            self.ok("mutation-%s" % name)
        else:
            self.fail("mutation-%s" % name, "the broken copy was NOT rejected")
        return detected

    def finish(self):
        print("MUTATIONS executed=%d rejected=%d" % (self.mutations_executed, self.mutations_rejected))
        print("SUMMARY %s pass=%d fail=%d notproven=%d"
              % (self.module, self.passed, self.failed, self.not_proven_count))
        if self.failed:
            return 1
        if self.not_proven_count:
            return 3
        return 0


def copy_tree(source, target):
    shutil.copytree(source, target)
    return target
