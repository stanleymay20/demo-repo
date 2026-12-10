"""Durable, concurrency-safe security state for multi-process enforcement.

The Agent Communication Firewall and the shared-resource broker need four pieces of state
that must hold across processes and restarts:

* single-use nonces / message ids (replay protection), consumed atomically;
* per-principal rate windows;
* the emergency-stop flag;
* identity revocations that every worker sees.

``InMemorySecurityState`` is for single-process use and tests. ``PostgresSecurityState``
stores everything in PostgreSQL so that N workers see one truth. Every method either
answers definitively or raises: callers treat an exception as "deny" (fail closed). There
is no fallback to local state when the database is unreachable.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import heapq
import re
from threading import RLock
from typing import Any, Callable, Protocol

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")


class SecurityStateUnavailable(RuntimeError):
    """State could not be read or written; the caller must deny."""


class SecurityState(Protocol):
    def consume(self, namespace: str, key: str, expires_at: datetime, now: datetime) -> bool:
        """Atomically record ``key``; True if it was unused, False if already consumed."""

    def admit_rate(self, principal: str, limit: int, window_seconds: int, now: datetime) -> bool:
        """Count one event for ``principal``; False if that would exceed ``limit`` in the window."""

    def emergency_stop(self) -> tuple[str, str] | None: ...

    def set_emergency_stop(self, actor: str, reason: str) -> None: ...

    def clear_emergency_stop(self, actor: str, reason: str) -> None: ...

    def is_revoked(self, principal: str) -> bool: ...

    def revoke(self, principal: str, actor: str, reason: str) -> None: ...


class InMemorySecurityState:
    def __init__(self, *, capacity: int = 100_000) -> None:
        self._seen: dict[tuple[str, str], datetime] = {}
        self._heap: list[tuple[datetime, tuple[str, str]]] = []
        self._rate: dict[str, deque[datetime]] = {}
        self._stop: tuple[str, str] | None = None
        self._revoked: set[str] = set()
        self._capacity = capacity
        self._lock = RLock()

    def consume(self, namespace: str, key: str, expires_at: datetime, now: datetime) -> bool:
        with self._lock:
            while self._heap and self._heap[0][0] <= now:
                exp, k = heapq.heappop(self._heap)
                if self._seen.get(k) == exp:
                    del self._seen[k]
            k = (namespace, key)
            if k in self._seen:
                return False
            if len(self._seen) >= self._capacity:
                raise SecurityStateUnavailable("replay cache exhausted")
            self._seen[k] = expires_at
            heapq.heappush(self._heap, (expires_at, k))
            return True

    def admit_rate(self, principal: str, limit: int, window_seconds: int, now: datetime) -> bool:
        with self._lock:
            window = self._rate.setdefault(principal, deque())
            while window and now - window[0] >= timedelta(seconds=window_seconds):
                window.popleft()
            if len(window) >= limit:
                return False
            window.append(now)
            return True

    def emergency_stop(self) -> tuple[str, str] | None:
        with self._lock:
            return self._stop

    def set_emergency_stop(self, actor: str, reason: str) -> None:
        with self._lock:
            self._stop = (actor, reason)

    def clear_emergency_stop(self, actor: str, reason: str) -> None:
        with self._lock:
            self._stop = None

    def is_revoked(self, principal: str) -> bool:
        with self._lock:
            return principal in self._revoked

    def revoke(self, principal: str, actor: str, reason: str) -> None:
        with self._lock:
            self._revoked.add(principal)


class PostgresSecurityState:
    """Shared security state in PostgreSQL.

    * Nonce consumption is a single ``INSERT ... ON CONFLICT DO NOTHING``: exactly one
      concurrent caller wins, with no read-then-write window.
    * Rate admission serialises per principal with a transaction-scoped advisory lock.
    * Times come from the caller (the authority's clock); the database never decides.
    * Short ``lock_timeout`` / ``statement_timeout`` keep a stuck lock from silently
      blocking every caller; a timeout raises and the caller denies.
    """

    def __init__(self, connection_factory: Callable[[], Any], *, prefix: str = "agentshield",
                 lock_timeout_ms: int = 5000, statement_timeout_ms: int = 10000) -> None:
        if not _IDENT.match(prefix):
            raise ValueError("prefix must be a simple SQL identifier")
        self._connect = connection_factory
        self._p = prefix
        self._lock_timeout = int(lock_timeout_ms)
        self._statement_timeout = int(statement_timeout_ms)

    @contextmanager
    def _tx(self):
        try:
            conn = self._connect()
        except Exception as exc:
            raise SecurityStateUnavailable(f"cannot connect: {type(exc).__name__}") from exc
        try:
            if conn.autocommit:
                raise ValueError("security state requires autocommit=False")
            with conn.cursor() as cur:
                cur.execute(f"SET LOCAL lock_timeout = {self._lock_timeout}")
                cur.execute(f"SET LOCAL statement_timeout = {self._statement_timeout}")
                yield cur
            conn.commit()
        except ValueError:
            conn.rollback()
            raise
        except Exception as exc:
            try:
                conn.rollback()
            finally:
                pass
            raise SecurityStateUnavailable(f"security state operation failed: {type(exc).__name__}") from exc
        finally:
            conn.close()

    def ensure_schema(self) -> None:
        p = self._p
        with self._tx() as cur:
            cur.execute("SHOW server_encoding")
            if cur.fetchone()[0].upper() not in ("UTF8", "UTF-8"):
                raise ValueError("security state requires a UTF8 database (SQL_ASCII breaks text binding)")
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {p}_consumed_keys (
                    namespace TEXT NOT NULL, key TEXT NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL, consumed_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (namespace, key))""")
            cur.execute(f"CREATE INDEX IF NOT EXISTS {p}_consumed_expiry ON {p}_consumed_keys (expires_at)")
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {p}_rate_events (
                    principal TEXT NOT NULL, at TIMESTAMPTZ NOT NULL)""")
            cur.execute(f"CREATE INDEX IF NOT EXISTS {p}_rate_idx ON {p}_rate_events (principal, at)")
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {p}_controls (
                    name TEXT PRIMARY KEY, active BOOLEAN NOT NULL, actor TEXT NOT NULL,
                    reason TEXT NOT NULL, changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())""")
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {p}_revocations (
                    principal TEXT PRIMARY KEY, actor TEXT NOT NULL, reason TEXT NOT NULL,
                    revoked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())""")

    @staticmethod
    def _utc(value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("times must be timezone-aware")
        return value.astimezone(timezone.utc)

    def consume(self, namespace: str, key: str, expires_at: datetime, now: datetime) -> bool:
        p = self._p
        with self._tx() as cur:
            # Expired keys are no longer needed: a message past expiry fails the time check.
            cur.execute(f"DELETE FROM {p}_consumed_keys WHERE namespace = %s AND key = %s AND expires_at <= %s",
                        (namespace, key, self._utc(now)))
            cur.execute(
                f"INSERT INTO {p}_consumed_keys (namespace, key, expires_at, consumed_at) VALUES (%s,%s,%s,%s)"
                " ON CONFLICT (namespace, key) DO NOTHING RETURNING 1",
                (namespace, key, self._utc(expires_at), self._utc(now)))
            return cur.fetchone() is not None

    def admit_rate(self, principal: str, limit: int, window_seconds: int, now: datetime) -> bool:
        p = self._p
        now = self._utc(now)
        with self._tx() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{p}:rate:{principal}",))
            cutoff = now - timedelta(seconds=window_seconds)
            cur.execute(f"DELETE FROM {p}_rate_events WHERE principal = %s AND at <= %s", (principal, cutoff))
            cur.execute(f"SELECT COUNT(*) FROM {p}_rate_events WHERE principal = %s AND at > %s",
                        (principal, cutoff))
            if cur.fetchone()[0] >= limit:
                return False
            cur.execute(f"INSERT INTO {p}_rate_events (principal, at) VALUES (%s, %s)", (principal, now))
            return True

    def emergency_stop(self) -> tuple[str, str] | None:
        with self._tx() as cur:
            cur.execute(f"SELECT active, actor, reason FROM {self._p}_controls WHERE name = 'emergency_stop'")
            row = cur.fetchone()
            return (row[1], row[2]) if row and row[0] else None

    def _set_stop(self, active: bool, actor: str, reason: str) -> None:
        with self._tx() as cur:
            cur.execute(
                f"INSERT INTO {self._p}_controls (name, active, actor, reason) VALUES ('emergency_stop', %s, %s, %s)"
                " ON CONFLICT (name) DO UPDATE SET active = EXCLUDED.active, actor = EXCLUDED.actor,"
                " reason = EXCLUDED.reason, changed_at = clock_timestamp()", (active, actor, reason))

    def set_emergency_stop(self, actor: str, reason: str) -> None:
        self._set_stop(True, actor, reason)

    def clear_emergency_stop(self, actor: str, reason: str) -> None:
        self._set_stop(False, actor, reason)

    def is_revoked(self, principal: str) -> bool:
        with self._tx() as cur:
            cur.execute(f"SELECT 1 FROM {self._p}_revocations WHERE principal = %s", (principal,))
            return cur.fetchone() is not None

    def revoke(self, principal: str, actor: str, reason: str) -> None:
        with self._tx() as cur:
            cur.execute(f"INSERT INTO {self._p}_revocations (principal, actor, reason) VALUES (%s, %s, %s)"
                        " ON CONFLICT (principal) DO NOTHING", (principal, actor, reason))


__all__ = ["InMemorySecurityState", "PostgresSecurityState", "SecurityState", "SecurityStateUnavailable"]
