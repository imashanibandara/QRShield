"""
Simple in-memory sliding-window rate limiter.

Why in-memory?
- Zero extra infrastructure or packages (no Redis needed for a single-process
  university project).
- Easy to inspect and explain in a viva.

Limitation to note in the report:
- Counters reset when the Flask process restarts and are not shared across
  multiple server workers. A production deployment would back this with Redis.
"""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import current_app, jsonify

from app.utils.security import get_client_ip


class SlidingWindowRateLimiter:
    """Tracks request timestamps per (scope, client_key) inside a time window."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check(self, scope: str, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """
        Record an attempt if allowed.

        Returns:
            (allowed, retry_after_seconds)
        """
        now = time.monotonic()
        cutoff = now - window_seconds
        bucket_key = (scope, key)

        with self._lock:
            timestamps = self._hits[bucket_key]
            # Drop expired timestamps outside the sliding window
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= max_requests:
                retry_after = max(1, math.ceil(window_seconds - (now - timestamps[0])))
                return False, retry_after

            timestamps.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded buckets (used by automated tests)."""
        with self._lock:
            self._hits.clear()


# Shared limiter instance for the application
limiter = SlidingWindowRateLimiter()


def rate_limit(scope: str, max_config_key: str, window_config_key: str):
    """
    Decorator that limits requests per client IP for an endpoint.

    Example:
        @rate_limit("auth_login", "RATE_LIMIT_AUTH_MAX", "RATE_LIMIT_AUTH_WINDOW_SECONDS")
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            max_requests = int(current_app.config.get(max_config_key, 10))
            window_seconds = int(current_app.config.get(window_config_key, 60))
            client_key = get_client_ip()

            allowed, retry_after = limiter.check(scope, client_key, max_requests, window_seconds)
            if not allowed:
                response = jsonify({
                    "error": "rate_limit_exceeded",
                    "message": f"Too many requests. Please try again in {retry_after} seconds.",
                    "retry_after_seconds": retry_after,
                })
                response.status_code = 429
                response.headers["Retry-After"] = str(retry_after)
                return response

            return view_func(*args, **kwargs)
        return wrapper
    return decorator
