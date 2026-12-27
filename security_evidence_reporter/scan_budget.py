"""Context-local, cooperative deadline for the registered scanner loop.

This bounds command collection and prevents new commands after expiration.
It cannot forcibly interrupt arbitrary Python code, OS calls, process launch,
or uninterruptible process cleanup. It is not a hard wall-clock guarantee.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import math
from time import monotonic

DEFAULT_SCAN_BUDGET_SECONDS = 30
_deadline = ContextVar("remeditrace_scan_deadline", default=None)


def current_deadline():
    return _deadline.get()


def budget_expired():
    deadline = current_deadline()
    return deadline is not None and monotonic() >= deadline


@contextmanager
def scan_budget(seconds=DEFAULT_SCAN_BUDGET_SECONDS):
    """Set a deadline for this context; nesting cannot extend a parent budget."""
    if (type(seconds) not in (int, float) or not 0 < seconds <= 300
            or not math.isfinite(seconds)):
        raise ValueError("Invalid scanner execution budget")
    deadline = monotonic() + seconds
    parent = current_deadline()
    if parent is not None:
        deadline = min(deadline, parent)
    token = _deadline.set(deadline)
    try:
        yield
    finally:
        _deadline.reset(token)
