"""Actual aiohttp tenant routes with a synthetic issuer and isolated fixtures."""
import asyncio
import importlib.util
import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import socketio
from aiohttp import FormData
from aiohttp.test_utils import TestClient, TestServer

from tenant_auth import COOKIE, Principal, Sessions
from tenant_storage import RETENTION_SECONDS
from ytdl import Download, DownloadInfo


class FakeIssuer:
    def __init__(self):
        self.principals = {
            'a1': Principal('account-a', 'key-a1', time.time() + 3600, key_name='Work key'),
            'a2': Principal('account-a', 'key-a2', time.time() + 3600, key_name='Personal key'),
            'b1': Principal('account-b', 'key-b1', time.time() + 3600),
        }
        self.callback = 'https://yt.laisky.com/auth/sso/callback'
        self.scoped_keys = True
        from tenant_sso import LaiskySSO
        self.flow = LaiskySSO(scoped_keys=True)
        self.begin = self.flow.begin
        self.redeem = self.flow.redeem

    async def inspect(self, handle):
        return self.principals.get(handle)

    async def revoke(self, handle):
        self.principals.pop(handle, None)


def info(name, filename, age=0):
    d = DownloadInfo(name, name, 'https://example.invalid/' + name, 'best', 'video', 'auto', 'any', '', '', None, None,
                     1, False, '')
    d.filename = filename
    d.job_id = {"a":"a"*32,"b":"b"*32,"old":"c"*32}[name]
    d.status = 'finished'
    d.timestamp -= int(age * 1e9)
    return d


@pytest.mark.asyncio
async def test_tenant_http_isolation_individual_key_switch_and_expiry(tmp_path, monkeypatch, request):
    root = tmp_path / 'tenants'
    root.mkdir()
    from Cryptodome.PublicKey import ECC
    pin = tmp_path / 'ordinary.pem'
    pin.write_text(ECC.generate(curve='Ed25519').public_key().export_key(format='PEM'))
    monkeypatch.setenv('TENANT_SSO_PUBLIC_KEY_FILE', str(pin))
    monkeypatch.setenv('TENANT_ROOT', str(root))
    spec = importlib.util.spec_from_file_location('tenant_main_test', Path(__file__).resolve().parents[1] / 'main.py')
    main = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = main
    spec.loader.exec_module(main)
    fake = FakeIssuer()
    main.tenant_sso = fake
    main.tenant_sessions = Sessions(fake)
    # Do not install application process signal handlers in a pytest loop.
    main.app.on_startup.remove(main._handle_stop_signals)
    a1, _ = await main.tenant_sessions.accept_handle('a1')
    a2, _ = await main.tenant_sessions.accept_handle('a2')
    b, _ = await main.tenant_sessions.accept_handle('b1')

    def headers(token, write=False):
        h = {'Cookie': f'{COOKIE}={token}', 'Host': 'yt.laisky.com'}
        if write:
            h['Origin'] = 'https://yt.laisky.com'
        return h

    async with TestClient(TestServer(main.app)) as client:
        from urllib.parse import parse_qs, urlsplit
        anonymous = await client.get('/', allow_redirects=False)
        assert anonymous.status == 302 and anonymous.headers['Location'] == '/auth/login'
        login = await client.get('/auth/login', allow_redirects=False)
        assert login.status == 302
        location = urlsplit(login.headers['Location'])
        assert location.scheme == 'https' and location.netloc == 'sso.laisky.com'
        query = parse_qs(location.query)
        assert 'key_login' not in query
        callback = parse_qs(urlsplit(query['redirect_to'][0]).query)
        assert callback['sso_challenge_method'] == ['S256'] and callback['sso_state']
        switch = await client.get('/auth/login?key_login=1', allow_redirects=False)
        assert parse_qs(urlsplit(switch.headers['Location']).query)['key_login'] == ['1']
        signed_out = await client.get('/auth/sign-in', allow_redirects=False)
        assert signed_out.status == 200
        html = await signed_out.text()
        assert html.count('<a href="login">Sign in</a>') == 1
        assert 'key_login' not in html and 'Use an API key' not in html
        assert not signed_out.cookies
        invalid = await client.get('/auth/sso/callback?sso_state=wrong&sso_code=synthetic-code', allow_redirects=False)
        assert invalid.status == 401
        async with main.tenant_runtime.lease_identity('key:account-a:key-a1') as ta, main.tenant_runtime.lease_identity('key:account-b:key-b1') as tb:
            assert ta is not tb
            for tenant, name, data in [(ta, 'a', 'synthetic-A'), (tb, 'b', 'synthetic-B')]:
                d = info(name, 'same.txt')
                job = Path(tenant.config.DOWNLOAD_DIR) / '.jobs' / d.job_id
                job.mkdir(parents=True)
                (job / 'same.txt').write_text(data)
                (job / 'active.txt').write_text('partial')
                d.blob_refs = main.tenant_runtime.storage.blobs.publish(Path(tenant.config.DOWNLOAD_DIR), d)
                await tenant.queue.done.put(Download.record(d))
            old = info('old', 'old.txt', RETENTION_SECONDS+1)
            old_dir = Path(ta.config.DOWNLOAD_DIR) / '.jobs' / old.job_id
            old_dir.mkdir(parents=True)
            (old_dir / 'old.txt').write_text('expired')
            await ta.queue.done.put(Download.record(old))
        import hashlib
        digest = hashlib.sha256(b"synthetic-A").hexdigest()
        public = "/download/" + digest[:2] + "/" + digest[2:4] + "/" + digest
        for h in ({}, headers(a1), headers(a2), headers(b)):
            response = await client.get(public, headers=h)
            assert response.status == 200 and await response.read() == b"synthetic-A"
            assert response.headers["Cache-Control"] == "public, max-age=3600, immutable"
            assert response.headers["Content-Disposition"] == "attachment"
        ranged = await client.get(public, headers={"Range": "bytes=0-2"})
        assert ranged.status == 206 and await ranged.read() == b"syn"
        assert ranged.headers["Cache-Control"] == "public, max-age=3600, immutable"
        assert (await client.head(public)).status == 200
        unknown = await client.get("/download/00/00/" + "0"*64)
        assert unknown.status == 404 and unknown.headers["Cache-Control"] == "private, no-store"
        assert (await client.get("/download/ff/" + public.split("/", 3)[3])).status == 404
        assert (await client.get('/history')).status == 401
        assert (await client.get('/download/' + 'a'*32 + '/same.txt')).status == 401
        for token, text, job_id in [(a1, 'synthetic-A','a'*32), (b, 'synthetic-B','b'*32)]:
            r = await client.get('/download/' + job_id + '/same.txt', headers=headers(token))
            assert r.status == 200
            assert await r.text() == text
            assert r.headers['Cache-Control'] == 'private, no-store'
            assert (await client.get('/download/' + job_id + '/active.txt', headers=headers(token))).status == 404
        assert (await client.get('/download/' + 'a'*32 + '/same.txt', headers=headers(a2))).status == 404
        assert (await client.get('/download/' + old.job_id + '/old.txt', headers=headers(a1))).status == 404
        for token, expected in [(a1, ['a']), (a2, []), (b, ['b'])]:
            r = await client.get('/history', headers=headers(token))
            assert r.status == 200
            data = json.loads(await r.text())
            assert [item['title'] for item in data['done'] ] == expected
        # Actual websocket clients, independently authorized and kept in
        # bounded revocation checks even when no download event is emitted.
        sa, sb = socketio.AsyncClient(reconnection=False), socketio.AsyncClient(reconnection=False)
        a_all, b_all = asyncio.Event(), asyncio.Event()
        received = {'a': [], 'b': []}
        identities = {}
        a_config, b_config = asyncio.Event(), asyncio.Event()
        @sa.on('configuration')
        async def socket_a_config(data):
            identities['a'] = json.loads(data)['ACTIVE_IDENTITY']
            a_config.set()
        @sb.on('configuration')
        async def socket_b_config(data):
            identities['b'] = json.loads(data)['ACTIVE_IDENTITY']
            b_config.set()
        a_disconnected = asyncio.Event()
        @sa.on('all')
        async def socket_a_all(data):
            received['a'].append(json.loads(data))
            a_all.set()
        @sb.on('all')
        async def socket_b_all(data):
            received['b'].append(json.loads(data))
            b_all.set()
        @sa.event
        async def disconnect():
            a_disconnected.set()
        try:
            for socket, token in [(sa, a1), (sb, b)]:
                await socket.connect(str(client.make_url('/')), headers={**headers(token), 'Origin': 'https://yt.laisky.com'}, transports=['websocket'])
            await asyncio.wait_for(asyncio.gather(a_all.wait(), b_all.wait(), a_config.wait(), b_config.wait()), timeout=10)
            assert identities['a'] == fake.principals['a1'].public_identity
            assert identities['b'] == fake.principals['b1'].public_identity
            assert 'name' not in identities['b'] and identities['a']['name'] == 'Work key'
            assert identities['a']['fingerprint'] != identities['b']['fingerprint']
            assert [row[1]['title'] for row in received['a'][0][1]] == ['a']
            assert [row[1]['title'] for row in received['b'][0][1]] == ['b']
            fake.principals.pop('a1')
            await asyncio.wait_for(a_disconnected.wait(), timeout=10)
            assert sb.connected
            # Signing in to a second key of the same account must advertise
            # that key, not the old key's label or fingerprint.
            sc = socketio.AsyncClient(reconnection=False)
            switched = asyncio.Event()
            @sc.on('configuration')
            async def switched_config(data):
                identities['switched'] = json.loads(data)['ACTIVE_IDENTITY']
                switched.set()
            try:
                await sc.connect(str(client.make_url('/')), headers={**headers(a2), 'Origin': 'https://yt.laisky.com'}, transports=['websocket'])
                await asyncio.wait_for(switched.wait(), timeout=10)
                assert identities['switched'] == fake.principals['a2'].public_identity
                assert identities['switched']['name'] == 'Personal key'
                assert identities['switched']['fingerprint'] != identities['a']['fingerprint']
            finally:
                await sc.disconnect()
        finally:
            await asyncio.gather(sa.disconnect(), sb.disconnect())
        fake.principals['a1'] = Principal('account-a', 'key-a1', time.time()+3600)
        a1, _ = await main.tenant_sessions.accept_handle('a1')
        import tenant_storage
        monkeypatch.setattr(tenant_storage, 'available_bytes', lambda path: 0)
        denied = FormData()
        denied.add_field('cookies', b'synthetic-cookie-fixture', filename='cookies.txt')
        assert (await client.post('/upload-cookies', data=denied, headers=headers(a1, True))).status == 507
        monkeypatch.setattr(tenant_storage, 'available_bytes', lambda path: 256*1024**2)
        form = FormData()
        form.add_field('cookies', b'synthetic-cookie-fixture', filename='cookies.txt')
        assert (await client.post('/upload-cookies', data=form, headers=headers(a1, True))).status == 200
        assert not json.loads(await (await client.get('/cookie-status', headers=headers(a2))).text())['has_cookies']
        assert not json.loads(await (await client.get('/cookie-status', headers=headers(b))).text())['has_cookies']
        # Another key of the same user cannot delete the first key's objects.
        await client.post('/delete', json={'ids': ['https://example.invalid/a'], 'where':'done','delete_files':True}, headers=headers(a2, True))
        assert (await client.get('/download/' + 'a'*32 + '/same.txt', headers=headers(a1))).status == 200
        assert (await client.post('/delete', json={'ids': ['https://example.invalid/a'], 'where':'done','delete_files':True}, headers=headers(a1, True))).status == 200
        assert (await client.get('/download/' + 'a'*32 + '/same.txt', headers=headers(a1))).status == 404
        assert (await client.get(public)).status == 404
        assert await (await client.get('/download/' + 'b'*32 + '/same.txt', headers=headers(b))).text() == 'synthetic-B'
        await ta.sweep()
        assert not old_dir.exists()
        assert (await client.get('/download/' + 'b'*32 + '/same.txt', headers=headers(a2))).status == 404
        fake.principals.pop('a1')
        assert (await client.get('/history', headers=headers(a1))).status == 401
        assert (await client.get('/history', headers=headers(a2))).status == 200
        logout = await client.post('/auth/logout', headers=headers(a2, True), allow_redirects=False)
        assert logout.status == 302 and logout.headers['Location'] == '/auth/sign-in'
        assert (await client.get('/auth/sign-in', allow_redirects=False)).status == 200
        assert (await client.get('/history', headers=headers(a2))).status == 401
        # A registration is not a permanent queue or worker allocation.
        from contextlib import AsyncExitStack
        from aiohttp import web
        runtime = main.tenant_runtime
        runtime.max_active_contexts = 4
        initial_contexts = len(runtime.tenants)
        for i in range(128):
            await runtime.ensure_identity(f"many-tenant-{i}")
        assert len(runtime.tenants) == initial_contexts
        assert len(list(runtime.storage.iter_owners())) >= 130
        async with runtime.lease_identity("key:account-b:key-b1") as pinned:
            for i in range(24):
                async with runtime.lease_identity(f"many-tenant-{i}") as loaded:
                    await asyncio.gather(*loaded.restoring)
                    assert len(runtime.tenants) <= 4
                    assert runtime.tenants[pinned.owner] is pinned
                    if i == 0:
                        (Path(loaded.config.DOWNLOAD_DIR)/"retained").write_text("same owner")
            async with runtime.lease_identity("many-tenant-0") as reloaded:
                assert (Path(reloaded.config.DOWNLOAD_DIR)/"retained").read_text() == "same owner"
        # All workers busy does not prevent new registration; after a lease is
        # released the newly registered owner can acquire an active context.
        async with AsyncExitStack() as stack:
            for i in range(4):
                loaded = await stack.enter_async_context(runtime.lease_identity(f"busy-{i}"))
                await asyncio.gather(*loaded.restoring)
            await runtime.ensure_identity("registered-while-busy")
            with pytest.raises(web.HTTPServiceUnavailable, match="workers busy"):
                async with runtime.lease_identity("registered-while-busy"):
                    pass
        async with runtime.lease_identity("registered-while-busy") as loaded:
            assert loaded.owner == runtime.storage.owner_id("registered-while-busy")
    sys.modules.pop(spec.name, None)
