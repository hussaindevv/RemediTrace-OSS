"""Bounded, shell-free subprocess capture for trusted Linux scanner commands.

This is a per-command resource guard, not a sandbox. An active scanner
deadline can further restrict command execution.
Callers must supply approved read-only commands, and handle collection errors.
"""

import math
import os
import selectors
import signal
import subprocess
import time

from security_evidence_reporter.scan_budget import current_deadline

DEFAULT_OUTPUT_LIMIT = 256 * 1024
READ_SIZE = 16 * 1024


class OutputLimitExceeded(OSError):
    """The combined stdout/stderr byte limit was exceeded; no result is usable."""


def run_bounded(command, *, timeout=5, max_output_bytes=DEFAULT_OUTPUT_LIMIT):
    """Return complete UTF-8 output or raise; never return truncated evidence.

    Linux/POSIX only. Timeout covers capture and waiting after process launch.
    On failure, kill the process group and reap its leader. Processes that
    deliberately escape the group and uninterruptible kernel waits are outside
    this guard's guarantees.
    """
    if os.name != "posix":
        raise OSError("Bounded command runner requires POSIX")
    if (not isinstance(command, (list, tuple)) or not command
            or any(type(arg) is not str or "\0" in arg for arg in command)
            or not command[0]):
        raise ValueError("Expected a nonempty command argument sequence")
    if (type(timeout) not in (int, float) or not 0 < timeout <= 300
            or not math.isfinite(timeout)):
        raise ValueError("Invalid command timeout")
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= 16 * 1024 * 1024:
        raise ValueError("Invalid command output limit")

    args = list(command)
    env = dict(os.environ, LC_ALL="C")
    started = time.monotonic()
    deadline = started + timeout
    shared = current_deadline()
    if shared is not None:
        deadline = min(deadline, shared)
    # Use the effective timeout in exceptions, and refuse a new process
    # when the shared deadline has already elapsed.
    timeout = deadline - started
    if timeout <= 0 or time.monotonic() >= deadline:
        raise subprocess.TimeoutExpired(args, max(0, timeout))
    process = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, shell=False, start_new_session=True, env=env,
    )
    buffers = [bytearray(), bytearray()]
    total = 0
    try:
        with selectors.DefaultSelector() as selector:
            for index, pipe in enumerate((process.stdout, process.stderr)):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, index)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                for key, _ in selector.select(remaining):
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(args, timeout)
                    try:
                        chunk = os.read(key.fd, min(READ_SIZE, max_output_bytes - total + 1))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > max_output_bytes:
                        raise OutputLimitExceeded("Combined command output exceeded limit")
                    buffers[key.data].extend(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(args, timeout)
        code = process.wait(timeout=remaining)
    except BaseException:
        # Do not poll/reap the leader before signaling its process group.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            process.wait()
        raise
    finally:
        process.stdout.close()
        process.stderr.close()
    return subprocess.CompletedProcess(
        args, code, buffers[0].decode("utf-8"), buffers[1].decode("utf-8")
    )
