"""
security.py
===========

Server-side security helpers for the Badminton Club UW-Oshkosh application.

Provides simple, dependency-free protections suitable for a public
demonstration:

    * RateLimiter  - limits requests per client within a sliding time window
    * LoginGuard   - locks out an account after repeated failed login attempts
    * Spam heuristics - detects likely spam in submitted content

All state is kept in memory (thread-safe) and uses only the Python standard
library. These are lightweight, best-effort defenses intended for a classroom
demonstration server, not a hardened production deployment.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

# A common spam signal: contact messages that contain a URL or "www." link.
_URL_RE = re.compile(r"https?://|www\.", re.IGNORECASE)


def message_looks_like_spam(text) -> bool:
    """Return True if *text* contains a URL, a common spam indicator."""
    return bool(_URL_RE.search(text or ""))


class RateLimiter:
    """A simple sliding-window rate limiter keyed by an arbitrary string."""

    def __init__(self, max_requests: int, window_seconds: float):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Return True if a request for *key* is within the rate limit."""
        now = time.time()
        with self._lock:
            window = self._hits[key]
            while window and window[0] <= now - self.window_seconds:
                window.popleft()
            if len(window) >= self.max_requests:
                return False
            window.append(now)
            return True

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()


class LoginGuard:
    """Tracks failed login attempts and enforces a temporary lockout."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: float = 900.0):
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._failures: dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def is_locked(self, key: str) -> bool:
        """Return True if *key* is currently locked out."""
        now = time.time()
        with self._lock:
            failures = [t for t in self._failures[key] if t > now - self.lockout_seconds]
            self._failures[key] = failures
            return len(failures) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._failures[key].append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()
