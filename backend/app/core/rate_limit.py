"""Tiny in-memory sliding-window limiter (single process; use Redis in production)."""
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

_hits: dict[str, deque] = defaultdict(deque)


def rate_limit(name: str, limit: int, window: int):
    def dep(request: Request):
        key = f"{name}:{request.client.host if request.client else 'unknown'}"
        now = time.time()
        q = _hits[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests. Try again later.")
        q.append(now)

    return dep


def reset_rate_limits():
    _hits.clear()
