"""Registered Laisky SSO code flow; credentials never enter the application URL.

This implementation intentionally does not accept a bearer supplied directly by
an external client. Only the backend's own one-use PKCE redemption creates a
local session. The key-origin provider extension is opt-in until qualified.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

from aiohttp import ClientError, ClientSession, ClientTimeout, web
from Cryptodome.PublicKey import ECC
from Cryptodome.Signature import eddsa

from tenant_auth import Principal

FLOW_COOKIE = '__Host-metube-flow'


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _uid(value):
    try:
        id_ = uuid.UUID(value)
        if id_.int != 0 and str(id_) == value:
            return value
    except (ValueError, AttributeError, TypeError):
        pass
    raise ValueError('invalid SSO UID')


def _claims(token):
    # Untrusted routing hints only; the fixed authority must verify the token
    # and return the same identity before it is ever acted on.
    parts = token.split('.')
    if len(parts) != 3 or len(token) > 8192:
        raise ValueError('invalid authority token')
    data = json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4)))
    if not isinstance(data, dict):
        raise ValueError('invalid authority token')
    return data


def _public_pin(pem):
    if not pem:
        return None
    key = ECC.import_key(pem)
    if key.curve != 'Ed25519' or key.has_private():
        raise ValueError('SSO pin must be an Ed25519 public key')
    return key


def _verify_signature(token, pin):
    if pin is None:
        return  # Synthetic unit transport only; production startup requires pins.
    header, payload, signature = token.split('.')
    def decode(value):
        return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
    metadata = json.loads(decode(header))
    if not isinstance(metadata, dict) or metadata.get('alg') != 'EdDSA' or metadata.get('crit'):
        raise ValueError('invalid SSO algorithm')
    eddsa.new(pin, 'rfc8032').verify((header + '.' + payload).encode('ascii'), decode(signature))


@dataclass
class Credential:
    access: str = field(repr=False)
    refresh: str | None = field(repr=False)
    expires: float
    refresh_expires: float
    uid: str
    key_id: str | None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)


class LaiskySSO:
    def __init__(self, *, origin='https://sso.laisky.com', callback='https://yt.laisky.com/auth/sso/callback',
                 client_id='metube', scoped_keys=False, clock=time.time, maximum=256, ordinary_public_key=None, scoped_public_key=None):
        parsed = urlsplit(origin)
        if parsed.scheme != 'https' or parsed.netloc != 'sso.laisky.com' or parsed.path or parsed.query or parsed.fragment:
            raise ValueError('SSO origin must be canonical')
        parsed = urlsplit(callback)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
            raise ValueError('SSO callback must be a registered HTTPS URL')
        self.origin, self.callback, self.client_id = origin, callback, client_id
        self.scoped_keys, self.clock, self.maximum = scoped_keys, clock, maximum
        self.ordinary_pin = _public_pin(ordinary_public_key)
        self.scoped_pin = _public_pin(scoped_public_key)
        if self.ordinary_pin and self.scoped_pin and self.ordinary_pin.export_key(format='raw') == self.scoped_pin.export_key(format='raw'):
            raise ValueError('ordinary and scoped SSO issuer pins must differ')
        self._flows = {}
        self._credentials: dict[str, Credential] = {}
        self._gate = asyncio.Semaphore(8)

    def begin(self, *, key_login=False):
        now = self.clock()
        self._flows = {k: v for k, v in self._flows.items() if v[2] > now}
        if len(self._flows) >= self.maximum:
            raise web.HTTPServiceUnavailable(reason='Sign-in capacity reached')
        state, verifier, cookie = [secrets.token_urlsafe(32) for _ in range(3)]
        self._flows[_digest(cookie)] = (state, verifier, now + 300)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        redirect = self.callback + '?' + urlencode({'sso_flow': 'code', 'sso_client_id': self.client_id,
            'sso_state': state, 'sso_challenge': challenge, 'sso_challenge_method': 'S256'})
        query = {'redirect_to': redirect}
        if key_login and self.scoped_keys:
            query['key_login'] = '1'
        return cookie, self.origin + '/?' + urlencode(query)

    async def _post(self, path, body, bearer=None):
        headers = {'Accept': 'application/json'}
        if bearer:
            headers['Authorization'] = 'Bearer ' + bearer
        try:
            async with self._gate, ClientSession(timeout=ClientTimeout(total=5)) as client:
                async with client.post(self.origin + path, json=body, headers=headers, allow_redirects=False) as response:
                    if response.status == 204 and path == "/sso/api-key/revoke":
                        return {}
                    if response.status in (400, 401, 403):
                        return None
                    if response.status != 200:
                        raise OSError('SSO unavailable')
                    raw = bytearray()
                    async for chunk in response.content.iter_chunked(8192):
                        raw.extend(chunk)
                        if len(raw) > 65536:
                            raise ValueError('invalid SSO response')
                    result = json.loads(raw)
                    if not isinstance(result, dict):
                        raise ValueError('invalid SSO response')
                    return result
        except (TimeoutError, OSError, ValueError, ClientError):
            raise OSError('SSO unavailable') from None

    async def redeem(self, cookie, state, code):
        if not all(isinstance(x, str) and 0 < len(x) <= 256 for x in (cookie, state, code)):
            raise web.HTTPUnauthorized(reason='Invalid sign-in')
        flow = self._flows.pop(_digest(cookie), None)
        if flow is None or flow[2] <= self.clock() or not secrets.compare_digest(flow[0], state):
            raise web.HTTPUnauthorized(reason='Invalid sign-in')
        result = await self._post('/sso/token', {'client_id': self.client_id, 'redirect_uri': self.callback,
            'code': code, 'state': state, 'code_verifier': flow[1]})
        if not result:
            raise web.HTTPUnauthorized(reason='Invalid sign-in')
        credential = self._parse_credential(result)
        now = self.clock()
        self._credentials = {k: v for k, v in self._credentials.items() if max(v.expires, v.refresh_expires) > now}
        if len(self._credentials) >= self.maximum:
            raise web.HTTPServiceUnavailable(reason='Sign-in capacity reached')
        handle = secrets.token_urlsafe(32)
        self._credentials[handle] = credential
        return handle

    def _parse_credential(self, result):
        token = result.get('access_token')
        if result.get('token_type') != 'Bearer' or not isinstance(token, str):
            raise ValueError('invalid SSO token response')
        claims = _claims(token)
        uid = _uid(claims.get('uid'))
        if claims.get('sub') != uid:
            raise ValueError('invalid SSO subject')
        now = self.clock()
        exp = claims.get('exp')
        if not isinstance(exp, (float, int)) or exp <= now:
            raise ValueError('invalid SSO expiry')
        if claims.get('iss') == 'laisky-sso':
            _verify_signature(token, self.ordinary_pin)
            return Credential(token, None, min(exp, now + 86400), 0, uid, None)
        if (not self.scoped_keys or claims.get('iss') != 'laisky-sso-api-key'
                or claims.get('aud') != [self.client_id] or claims.get('scope') != 'metube:access'
                or not isinstance(claims.get('token_id'), str) or exp > now + 310):
            raise ValueError('invalid scoped SSO token')
        _verify_signature(token, self.scoped_pin)
        refresh = result.get('refresh_token')
        ttl = result.get('refresh_expires_in')
        if not isinstance(refresh, str) or not 0 < len(refresh) <= 4096 or not isinstance(ttl, (int, float)) or not 0 < ttl <= 86400:
            raise ValueError('invalid SSO refresh')
        return Credential(token, refresh, exp, now + ttl, uid, claims['token_id'])

    async def inspect(self, handle):
        c = self._credentials.get(handle)
        if c is None:
            return None
        async with c.lock:
            now = self.clock()
            if c.key_id is None:
                if c.expires <= now:
                    return None
                result = await self._post('/query', {'query': 'query { WhoAmI { id username } }'}, c.access)
                if not result or result.get('errors'):
                    return None
                actual = (result.get('data') or {}).get('WhoAmI') or {}
                return (Principal(c.uid, None, c.expires, account_name=actual.get('username'))
                        if actual.get('id') == c.uid else None)
            if c.expires <= now + 10:
                if c.refresh_expires <= now:
                    return None
                result = await self._post('/sso/api-key/refresh', {'client_id': self.client_id}, c.refresh)
                if not result:
                    return None
                updated = self._parse_credential(result)
                if updated.uid != c.uid or updated.key_id != c.key_id:
                    return None
                c.access, c.refresh, c.expires = updated.access, updated.refresh, updated.expires
                c.refresh_expires = min(c.refresh_expires, updated.refresh_expires)
            result = await self._post('/sso/api-key/introspect', {'client_id': self.client_id}, c.access)
            if (not result or result.get('active') is not True or result.get('uid') != c.uid
                    or result.get('token_id') != c.key_id or result.get('scope') != 'metube:access'):
                return None
            # Optional display metadata is accepted only after the scoped
            # authority verified the exact UID/key ID/scope above.
            return Principal(c.uid, c.key_id, c.refresh_expires, key_name=result.get("key_name"))

    def forget(self, handle):
        self._credentials.pop(handle, None)

    async def revoke(self, handle):
        c = self._credentials.pop(handle, None)
        if c is None or c.key_id is None:
            return
        async with c.lock:
            try:
                await self._post('/sso/api-key/revoke', {'client_id': self.client_id}, c.refresh)
            except OSError:
                # Local session is already invalid and the provider's grant
                # remains short-lived. Never restore the local session.
                pass
