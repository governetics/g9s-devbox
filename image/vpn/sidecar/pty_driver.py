"""The driver's terminal: a PTY owned by the supervisor, the one-time code
written only after the prompt (design 61-control-plane.md section 5;
RB-A2-05; B-A2-06).

Why a PTY here and not the container's own stdin: the code must reach the
driver without appearing in argv, environment, files or logs, and the
supervisor must be the only writer. So the supervisor opens the terminal,
the driver gets its slave end as the controlling terminal and as its stdio,
and a reader thread of the supervisor watches the master end:

* complete lines go to the owner (``on_line``) — the owner redacts them
  against the code before they reach any journal; a line that carries the
  driver's session term (the adapter's ``session_term``, B-011) is parsed
  and put up for the owner as well — see ``events`` below;
* the unfinished tail — text without a newline — is the candidate for a
  prompt: the adapter's ``otp_prompt`` matched on it is the only trigger
  that writes the code (after the adapter's ``otp_send_delay``); a request
  for input met **before** that prompt ends the attempt as
  ``unexpected-prompt`` (a known preceding prompt with its label, or any
  tail that ends like a request for input — ``adapters.UNKNOWN_PROMPT``);
  no prompt within ``prompt_timeout`` ends it as ``prompt-timeout``. In both
  outcomes the code was never written: the decision and the write are
  mutually exclusive under one lock.

Echo is taken off the slave before the driver starts, so whatever the driver
reads (``input()`` or ``getpass()``, which restores the attributes it found)
is not reflected to the master and never becomes output.

The child is started the ``pty.fork()`` way — a new session, the slave
opened after ``setsid`` so it becomes the controlling terminal — with
nothing but system calls between fork and exec: the supervisor has threads
(the control endpoint) and ``preexec_fn`` is not safe with threads.
"""

import errno
import fcntl
import os
import queue
import re
import select
import signal
import subprocess
import termios
import threading
import time

from adapters import UNKNOWN_PROMPT, otp_settings, parse_session_term

EVENT_UNEXPECTED_PROMPT = "unexpected-prompt"
EVENT_PROMPT_TIMEOUT = "prompt-timeout"
EVENT_SESSION_TERM = "session-term"

READ_CHUNK = 4096
POLL_SECONDS = 0.1
# A tail counts as a request for input only after it sat unchanged this long:
# a line still being written is not a prompt (the declared prompt itself is
# matched at once — it cannot continue).
QUIET_SECONDS = 1.0
STOP_TIMEOUT = 3.0  # the compose stop grace period is 10 s
CLOSE_RANGE = 4096  # descriptors from 3 up to this number are closed in the child


class ChildProcess:
    """A process started by ``os.fork()`` with the surface the supervisor
    uses from ``subprocess.Popen`` (``pid``, ``poll``, ``wait``,
    ``terminate``, ``kill``, ``returncode``; a signal death is ``-N``)."""

    def __init__(self, pid, argv):
        self.pid = pid
        self.argv = list(argv)
        self.returncode = None

    def poll(self):
        if self.returncode is None:
            try:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
            except ChildProcessError:  # reaped elsewhere: not ours any more
                self.returncode = 1
                return self.returncode
            if pid == self.pid:
                self.returncode = _exit_code(status)
        return self.returncode

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.returncode is None:
            if self.poll() is None:
                if deadline is not None and time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(self.argv, timeout)
                time.sleep(0.05)
        return self.returncode

    def terminate(self):
        self._signal(signal.SIGTERM)

    def kill(self):
        self._signal(signal.SIGKILL)

    def _signal(self, signum):
        if self.returncode is None:
            try:
                os.kill(self.pid, signum)
            except ProcessLookupError:
                pass


def _exit_code(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return 1


def open_terminal():
    """``(master_fd, slave_fd)`` of a new PTY pair with ``ECHO`` and
    ``ECHONL`` off on the slave — before any process sees it. Both
    descriptors are above the stdio numbers (the child closes every
    descriptor from 3 up except the slave before it opens the terminal by
    name)."""
    master, slave = os.openpty()
    try:
        master = _above_stdio(master)
        slave = _above_stdio(slave)
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
    except BaseException:
        os.close(master)
        os.close(slave)
        raise
    return master, slave


def _above_stdio(fd):
    if fd >= 3:
        return fd
    moved = fcntl.fcntl(fd, fcntl.F_DUPFD, 3)
    os.close(fd)
    return moved


def echo_off(slave_fd):
    """True when neither ``ECHO`` nor ``ECHONL`` is set on the slave."""
    flags = termios.tcgetattr(slave_fd)[3]
    return not flags & (termios.ECHO | termios.ECHONL)


def resolve_program(argv, env):
    """The file ``os.execve`` needs for ``argv[0]``: a name without a slash is
    looked up in the PATH of the driver's environment, the way a shell and
    ``subprocess.Popen`` do it — the raw ``execve`` does not (the stand,
    2026-12-16: every start of an OTP driver ended with exit 127, while the
    same argv without a terminal started). ``FileNotFoundError`` when there
    is none: the answer ``subprocess.Popen`` gives to the same argv."""
    name = argv[0]
    if os.sep in name:
        return name
    for directory in os.get_exec_path(env):
        candidate = os.path.join(directory or os.curdir, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)


def spawn(argv, env, master_fd, slave_fd):
    """``pty.fork()`` with a prepared slave: the child closes every other
    descriptor, calls ``setsid()``, opens the slave by name (the controlling
    terminal of the new session), makes it its stdio and execs ``argv``.
    Returns the ``ChildProcess``; the parent closes ``slave_fd`` itself.

    The child keeps its copy of ``slave_fd`` until the new open is done: on
    some systems a terminal whose last slave descriptor closed is gone —
    the open by name would then not reach this master. Descriptors are
    closed up to ``CLOSE_RANGE`` only (a loop over a million takes a
    second; the supervisor holds a handful, all far below)."""
    name = os.ttyname(slave_fd)
    # Encoded before the fork: the child allocates as little as possible
    # (other threads of the supervisor may hold allocator locks at fork time).
    path = os.fsencode(resolve_program(argv, env))
    argv_b = [os.fsencode(arg) for arg in argv]
    env_b = dict((os.fsencode(key), os.fsencode(value)) for key, value in env.items())
    pid = os.fork()
    if pid == 0:  # the child: system calls only, then exec
        try:
            os.closerange(3, slave_fd)
            os.closerange(slave_fd + 1, CLOSE_RANGE)
            os.setsid()
            tty = os.open(name, os.O_RDWR)
            os.dup2(tty, 0)
            os.dup2(tty, 1)
            os.dup2(tty, 2)
            if tty > 2:
                os.close(tty)
            os.close(slave_fd)
            os.execve(path, argv_b, env_b)
        except BaseException:
            os._exit(127)
    return ChildProcess(pid, argv)


class PtyDriver:
    """The driver process on the supervisor's terminal. ``code`` is the
    ``bytearray`` the owner holds for the attempt (the owner zeroes it after
    the outcome; the last write takes a copy); ``on_line`` receives every
    complete line of the driver's output as ``bytes`` (the owner redacts);
    ``log`` receives the reader's own lines. Outcomes for the owner's main
    loop land in ``events`` (``queue.Queue`` of ``(name, detail)``): the
    prompt outcomes ``unexpected-prompt`` and ``prompt-timeout`` — both with
    the code never written — and the session term of the driver's line
    (``session-term`` with the parsed ``{"expires_at", "duration_s"}``,
    B-011): the queue carries more than the outcomes of the prompt."""

    def __init__(self, adapter, code, on_line, log, connect_timeout=0,
                 clock=time.monotonic, sleep=time.sleep):
        self.adapter = adapter
        self.settings = otp_settings(adapter)
        timeout = self.settings["prompt_timeout"]
        if connect_timeout:
            timeout = min(timeout, float(connect_timeout))  # never beyond the manifest's bound
        self.prompt_timeout = timeout
        self.prompt_re = None if self.settings["otp_prompt"] is None else re.compile(self.settings["otp_prompt"])
        self.pre_prompts = [(re.compile(pattern), label) for pattern, label in self.settings["otp_pre_prompts"]]
        self.unknown_re = re.compile(UNKNOWN_PROMPT[0])
        self.code = code
        self.on_line = on_line
        self.log = log
        self.clock = clock
        self.sleep = sleep
        self.proc = None
        self.master = None
        self.events = queue.Queue()
        self._lock = threading.Lock()
        self._decided = False  # the code was written, or the attempt ended without it
        self._stopping = False
        self._reader = None
        self.prompt_seen = None  # monotonic second the prompt was met, for the tests
        self.sent = None  # how the code was written ("after the prompt"), None while it was not

    # ---- lifecycle ---------------------------------------------------------

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None

    @property
    def pid(self):
        return self.proc.pid if self.proc is not None else None

    def poll(self):
        return self.proc.poll() if self.proc is not None else None

    def start(self, argv, env):
        self.master, slave = open_terminal()
        try:
            self.proc = spawn(argv, env, self.master, slave)
        finally:
            os.close(slave)
        self._reader = threading.Thread(target=self._read_loop, name="pty-reader", daemon=True)
        self._reader.start()
        return self.proc

    def stop(self, timeout=STOP_TIMEOUT):
        """Ends the attempt: no write after this call, the driver is
        terminated (killed when it ignores the term), the master is closed."""
        with self._lock:
            self._stopping = True
            self._decided = True
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self._reader is not None:
            self._reader.join(timeout=STOP_TIMEOUT)
        if self.master is not None:
            os.close(self.master)
            self.master = None

    # ---- the reader --------------------------------------------------------

    def _read_loop(self):
        buffer = b""  # bytes not yet split into lines; the part after the last newline is the tail
        last_line = b""
        tail_since = self.clock()
        started = tail_since
        try:
            while not self._stopping:
                now = self.clock()
                if not self._decided and self.prompt_re is None and now - started >= self.settings["otp_send_delay"]:
                    self._write_code("fixed delay after the driver start", 0)  # the no-prompt mode (stand mechanics)
                ready = select.select([self.master], [], [], POLL_SECONDS)[0]
                if ready:
                    try:
                        data = os.read(self.master, READ_CHUNK)
                    except OSError as exc:
                        if exc.errno != errno.EIO:  # EIO: the slave side is gone (the driver exited)
                            raise
                        data = b""
                    if not data:
                        break
                    buffer += data
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        last_line = line.rstrip(b"\r")
                        self.on_line(last_line)
                        parsed = parse_session_term(self.adapter, last_line)
                        if parsed is not None:
                            # The line of a live session arrives after the code
                            # was sent (``_decided`` is checked below) and after
                            # the hook ``connect``: this spot runs for every
                            # whole line, whatever the attempt decided.
                            self.events.put((EVENT_SESSION_TERM, parsed))
                            self.log("driver reported the session term")
                    tail_since = self.clock()
                if self._decided:
                    continue
                if self.prompt_re is None:
                    continue  # the no-prompt mode: nothing to recognise, the connect bound is the owner's
                if self.prompt_re.search(buffer):
                    self.prompt_seen = self.clock()
                    self._write_code("after the prompt", self.settings["otp_send_delay"])
                    continue
                if now >= started + self.prompt_timeout:
                    with self._lock:
                        self._decided = True
                    self.events.put((EVENT_PROMPT_TIMEOUT, "no prompt within %d s" % self.prompt_timeout))
                    continue
                if self.clock() - tail_since >= QUIET_SECONDS:
                    label = self._request_label(buffer, last_line)
                    if label:
                        with self._lock:
                            self._decided = True
                        self.events.put((EVENT_UNEXPECTED_PROMPT, label))
        except Exception as exc:  # the reader must not die silently
            self.log("WARN pty reader stopped: %s: %s" % (type(exc).__name__, exc))

    def _request_label(self, tail, last_line):
        """The label of a request for input met before the prompt: a known
        preceding prompt (matched on the unfinished tail or on the last
        completed line, with and without its newline — the realm selection of
        the pinned driver is a line), else the generic rule on the tail."""
        for pattern, label in self.pre_prompts:
            if pattern.search(tail) or pattern.search(last_line) or pattern.search(last_line + b"\n"):
                return label
        if self.unknown_re.search(tail):
            return UNKNOWN_PROMPT[1]
        return None

    def _write_code(self, how, delay):
        """Writes the code after ``delay`` seconds; exactly once, and never
        once the attempt was decided (stopping, an outcome)."""
        with self._lock:
            if self._decided:
                return
        if delay > 0:
            self.sleep(delay)
        with self._lock:
            if self._decided:
                return
            self._decided = True
            payload = bytes(self.code) + b"\n"
        os.write(self.master, payload)
        self.sent = how
        self.log("one-time code written to the driver (%s)" % how)
