"""Server-side identity boundary for the fork's authenticated tenant mode.

No API key or provider session handle is persisted. Browser cookies carry an
opaque local session token; restarting the service requires another login,
while storage remains keyed to the stable authority credential ID.
"""
from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Protocol

from aiohttp import web

COOKIE = "__Host-metube-session"


@dataclass(frozen=True)
class Principal:
    uid: str
    key_id: str | None
    expires_at: float
    key_name: str | None = field(default=None, repr=False, compare=False)
    account_name: str | None = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        if (not isinstance(self.uid, str) or not self.uid or len(self.uid) > 128
                or self.uid != self.uid.strip()):
            raise ValueError("invalid authority principal")
        if self.key_id is not None and (not isinstance(self.key_id, str) or not self.key_id
                                       or len(self.key_id) > 128):
            raise ValueError("invalid authority credential identifier")
        if not isinstance(self.expires_at, (float, int)) or not 0 < self.expires_at < 1e12:
            raise ValueError("invalid authority expiry")
        # Display hints are optional, bounded, and not part of authorization.
        for field_name, allowed in (("key_name", self.key_id is not None),
                                    ("account_name", self.key_id is None)):
            name = getattr(self, field_name)
            if (not allowed or not isinstance(name, str) or not name.strip()
                    or len(name) > 128 or not name.isprintable()
                    or name.strip() in (self.uid, self.key_id)):
                name = None
            else:
                name = name.strip()
            object.__setattr__(self, field_name, name)

    @property
    def public_identity(self):
        # Never return UID, stable authority ID, namespace, or long-lived key.
        if self.key_id is None:
            identity = {"kind": "account"}
            if self.account_name:
                identity["name"] = self.account_name
            return identity
        fingerprint = hashlib.sha256(("metube-display:" + self.namespace).encode()).hexdigest()[:12]
        identity = {"kind": "api_key", "fingerprint": fingerprint}
        if self.key_name:
            identity["name"] = self.key_name
        return identity


    @property
    def namespace(self):
        # Scope API keys by their verified issuer ID and owner; username login
        # has its own account namespace, never a wildcard over key namespaces.
        return f"key:{self.uid}:{self.key_id}" if self.key_id is not None else f"account:{self.uid}"


class Authority(Protocol):
    async def inspect(self, handle: str) -> Principal | None:
        """Return live principal, or None if revoked/expired/denied."""


@dataclass(frozen=True)
class Session:
    handle: str
    principal: Principal
    expires_at: float


class Sessions:
    def __init__(self, authority: Authority, *, maximum=256, clock=time.time):
        self.authority = authority
        self.maximum = maximum
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = asyncio.Lock()
        self._authority_gate = asyncio.Semaphore(8)

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    async def _inspect(self, handle: str) -> Principal | None:
        try:
            async with self._authority_gate:
                return await asyncio.wait_for(self.authority.inspect(handle), timeout=5)
        except (TimeoutError, OSError, ValueError):
            raise web.HTTPServiceUnavailable(reason="Identity authority unavailable") from None

    async def accept_handle(self, handle: str) -> tuple[str, Principal]:
        if not isinstance(handle, str) or not 0 < len(handle) <= 4096:
            raise web.HTTPUnauthorized(reason="Invalid authority session")
        principal = await self._inspect(handle)
        if principal is None or principal.expires_at <= self.clock():
            raise web.HTTPUnauthorized(reason="Invalid credential")
        async with self._lock:
            now = self.clock()
            for digest, session in tuple(self._sessions.items()):
                if session.expires_at <= now:
                    self._discard(digest)
            if len(self._sessions) >= self.maximum:
                raise web.HTTPServiceUnavailable(reason="Session capacity reached")
            token = secrets.token_urlsafe(32)
            self._sessions[self._digest(token)] = Session(handle, principal, min(principal.expires_at, now + 86400))
        return token, principal

    async def authenticate(self, token: str | None) -> Principal:
        if not isinstance(token, str) or len(token) != 43:
            raise web.HTTPUnauthorized(reason="Sign in required")
        digest = self._digest(token)
        session = self._sessions.get(digest)
        if session is None or session.expires_at <= self.clock():
            self._discard(digest)
            raise web.HTTPUnauthorized(reason="Sign in required")
        principal = await self._inspect(session.handle)
        if (principal is None or principal.expires_at <= self.clock()
                or principal.uid != session.principal.uid or principal.key_id != session.principal.key_id
                or self._sessions.get(digest) is not session):
            self._discard(digest)
            raise web.HTTPUnauthorized(reason="Sign in required")
        return principal

    def _discard(self, digest):
        session = self._sessions.pop(digest, None)
        if session and hasattr(self.authority, 'forget'):
            self.authority.forget(session.handle)

    def is_local_active(self, token):
        if not isinstance(token, str) or len(token) != 43:
            return False
        session = self._sessions.get(self._digest(token))
        return session is not None and session.expires_at > self.clock()

    def logout(self, token: str | None):
        if isinstance(token, str) and len(token) == 43:
            session = self._sessions.pop(self._digest(token), None)
            return session.handle if session else None
