#!/usr/bin/env python3
"""Terminal of the one-time code for the P3V stand scenarios (standard library only).

The client ``g9s-vpn connect <profile>`` takes the code from a terminal only
(visible input(), never an argument, a variable or a pipe), so the stand
plays the operator at a real terminal: this helper runs one command under a
pseudo-terminal, waits until the command prints the prompt, then types the
code and a newline on the terminal, and copies everything the terminal shows
to its own stdout until the command ends. Its exit code is the command's.

    _otp_term.py --prompt 'OTP for corp2: ' [--window SECONDS] [--prompt-timeout SECONDS]
                 [--close-after-code SECONDS] [--code-env NAME] (--cmd 'shell command line' | -- command args...)

The code is read from the environment variable NAME (STAND_OTP_CODE by
default) — a test value of the stand — and is never printed by the helper
itself; the echo of the terminal shows it once, as the terminal of the
operator would (the visible input). Carriage returns are dropped from the
copy. The verdict line of the client is followed by the client's own hint
and, over SSH, by the transport line of the connection — the scenarios
read it back with verdict_in (the last line that starts with a verdict
word), never as the last line of the output.
``--close-after-code S`` closes the terminal S seconds after the code was
typed (the operator walked away: the command gets SIGHUP/SIGTERM through its
process group) and exits 3 — the scenario then proves that the attempt went
on in the supervisor (S-M20-C2 step 4).

Exit codes: those of the command; 3 — the terminal was closed after the code
(``--close-after-code``); 4 — the prompt did not appear within the prompt
timeout (nothing was typed, the command was stopped); 5 — the window ended
(the command was stopped). All three are outside the verdict dictionary of
the client on purpose: a scenario reads them as "no verdict".
"""

import argparse
import errno
import os
import pty
import select
import signal
import subprocess
import sys
import time

EXIT_CLOSED = 3
EXIT_NO_PROMPT = 4
EXIT_WINDOW = 5


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Type the one-time code at a terminal of the stand.")
    parser.add_argument("--prompt", required=True, help="the text the command prints before reading the code")
    parser.add_argument("--window", type=float, default=200.0, help="stop the command after this many seconds")
    parser.add_argument("--prompt-timeout", type=float, default=90.0,
                        help="stop the command when the prompt did not appear (nothing is typed)")
    parser.add_argument("--close-after-code", type=float, default=0.0,
                        help="close the terminal this many seconds after the code was typed")
    parser.add_argument("--code-env", default="STAND_OTP_CODE", help="environment variable that holds the code")
    parser.add_argument("--cmd", help="a shell command line (bash -c)")
    parser.add_argument("command", nargs="*", help="the command and its arguments (with --)")
    return parser.parse_args(argv)


def child_setup(slave):
    """A new session with the slave as its controlling terminal."""
    os.setsid()
    try:
        import fcntl
        import termios
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    except (ImportError, OSError):
        pass


def stop(proc):
    """SIGTERM to the whole process group of the command, then SIGKILL if needed."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def main(argv=None):
    args = parse_args(argv)
    if bool(args.cmd) == bool(args.command):
        sys.stderr.write("_otp_term.py: give exactly one of --cmd or -- command\n")
        return 2
    code = os.environ.get(args.code_env, "")
    argv_command = ["bash", "-c", args.cmd] if args.cmd else list(args.command)
    out = sys.stdout.buffer
    master, slave = pty.openpty()
    proc = subprocess.Popen(argv_command, stdin=slave, stdout=slave, stderr=slave,
                            preexec_fn=lambda: child_setup(slave), close_fds=True)
    os.close(slave)
    prompt = args.prompt.encode("utf-8")
    buffer = b""
    sent_at = None
    started = time.monotonic()
    status = None

    def emit(chunk):
        out.write(chunk.replace(b"\r\n", b"\n").replace(b"\r", b""))
        out.flush()

    try:
        while True:
            remaining = args.window - (time.monotonic() - started)
            if remaining <= 0:
                sys.stderr.write("_otp_term.py: window of %gs ended; stopping the command\n" % args.window)
                stop(proc)
                status = EXIT_WINDOW
                break
            if sent_at is not None and args.close_after_code > 0 and time.monotonic() - sent_at >= args.close_after_code:
                sys.stderr.write("_otp_term.py: closing the terminal %gs after the code\n" % args.close_after_code)
                stop(proc)
                status = EXIT_CLOSED
                break
            ready, _unused_w, _unused_x = select.select([master], [], [], 0.2)
            if not ready:
                if sent_at is None and time.monotonic() - started >= args.prompt_timeout:
                    sys.stderr.write("_otp_term.py: the prompt did not appear within %gs; nothing was typed; "
                                     "stopping the command\n" % args.prompt_timeout)
                    stop(proc)
                    status = EXIT_NO_PROMPT
                    break
                if proc.poll() is not None:
                    break  # the command ended by itself
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:  # the slave side closed: the command ended
                    break
                raise
            if not chunk:
                break
            emit(chunk)
            buffer = (buffer + chunk)[-4096:]
            if sent_at is None and b"\n" in buffer:
                buffer = buffer[buffer.rfind(b"\n") + 1:]  # the candidate is the unfinished tail only
            if sent_at is None and buffer.endswith(prompt):
                time.sleep(0.3)  # the operator sees the prompt before typing
                os.write(master, code.encode("utf-8") + b"\n")
                sent_at = time.monotonic()
                buffer = b""
    finally:
        if proc.poll() is None:
            stop(proc)
        os.close(master)
    if status is not None:
        return status
    return proc.returncode if proc.returncode >= 0 else 128 - proc.returncode


if __name__ == "__main__":
    sys.exit(main())
