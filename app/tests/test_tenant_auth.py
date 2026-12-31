"""Synthetic authority behavior, no real credentials or network."""
import pytest
from aiohttp import web
from tenant_auth import Principal, Sessions


class FakeAuthority:
    def __init__(self):
        self.keys = {'fake-a1': 'handle-a1', 'fake-a2': 'handle-a2', 'fake-b': 'handle-b'}
        self.principals = {
            'handle-a1': Principal('account-a', 'key-a1', 10000),
            'handle-a2': Principal('account-a', 'key-a2', 10000),
            'handle-b': Principal('account-b', 'key-b', 10000),
        }

    async def exchange_key(self, key):
        return self.keys.get(key)

    async def inspect(self, handle):
        return self.principals.get(handle)


@pytest.mark.asyncio
async def test_distinct_keys_of_same_account_have_distinct_namespaces():
    authority = FakeAuthority()
    sessions = Sessions(authority, clock=lambda: 1)
    a1, p1 = await sessions.accept_handle('handle-a1')
    a2, p2 = await sessions.accept_handle('handle-a2')
    b, p3 = await sessions.accept_handle('handle-b')
    assert p1.uid == p2.uid != p3.uid
    assert len({p1.public_identity["fingerprint"], p2.public_identity["fingerprint"], p3.public_identity["fingerprint"]}) == 3
    assert Principal(p1.uid, None, 10000, key_name="irrelevant").public_identity == {"kind": "account"}
    assert Principal(p1.uid, None, 10000, account_name="Synthetic User").public_identity == {
        "kind": "account", "name": "Synthetic User"
    }
    assert Principal(p1.uid, None, 10000, account_name=p1.uid).public_identity == {"kind": "account"}
    assert Principal(p1.uid, p1.key_id, 10000, account_name="irrelevant").public_identity == p1.public_identity
    named = Principal(p1.uid, p1.key_id, 10000, key_name="Work key")
    assert named.public_identity == {**p1.public_identity, "name": "Work key"}
    assert "Work key" not in repr(named)
    assert Principal(p1.uid, p1.key_id, 10000, key_name="bad\nname").public_identity == p1.public_identity
    assert p1.key_id not in str(named.public_identity) and p1.uid not in str(named.public_identity)
    assert len({p1.namespace, p2.namespace, p3.namespace}) == 3
    assert Principal(p1.uid, None, 10000).namespace != p1.namespace
    assert a1 != a2 != b
    assert await sessions.authenticate(a1) == p1
    assert await sessions.authenticate(a2) == p2
    assert await sessions.authenticate(b) == p3
    assert all('fake-' not in repr(s) for s in sessions._sessions.values())
    authority.principals.pop('handle-a1')
    with pytest.raises(web.HTTPUnauthorized):
        await sessions.authenticate(a1)
    assert await sessions.authenticate(a2) == p2
    sessions.logout(a2)
    with pytest.raises(web.HTTPUnauthorized):
        await sessions.authenticate(a2)
    with pytest.raises(web.HTTPUnauthorized):
        await sessions.accept_handle('invalid-handle')


@pytest.mark.asyncio
async def test_reassigned_handle_does_not_move_session_across_accounts():
    authority = FakeAuthority()
    sessions = Sessions(authority, clock=lambda: 1)
    token, _ = await sessions.accept_handle('handle-a1')
    authority.principals['handle-a1'] = authority.principals['handle-b']
    with pytest.raises(web.HTTPUnauthorized):
        await sessions.authenticate(token)
