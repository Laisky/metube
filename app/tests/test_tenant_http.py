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
from tenant_storage import QuotaSlots, RETENTION_SECONDS
from ytdl import Download, DownloadInfo


class FakeIssuer:
    def __init__(self):
        self.principals = {
            'a1': Principal('account-a', 'key-a1', time.time() + 3600),
            'a2': Principal('account-a', 'key-a2', time.time() + 3600),
            'b1': Principal('account-b', 'key-b1', time.time() + 3600),
        }
        self.callback = 'https://yt.laisky.com/auth/sso/callback'
        self.scoped_keys = True

    async def inspect(self, handle):
        return self.principals.get(handle)


def info(name, filename, age=0):
    d = DownloadInfo(name, name, 'https://example.invalid/' + name, 'best', 'video', 'auto', 'any', '', '', None, None,
                     1, False, '')
    d.filename = filename
    d.job_id = {"a":"a"*32,"b":"b"*32,"old":"c"*32}[name]
    d.status = 'finished'
    d.timestamp -= int(age * 1e9)
    return d


@pytest.mark.asyncio
async def test_tenant_http_isolation_same_uid_switch_and_expiry(tmp_path, monkeypatch):
    root = tmp_path / 'tenants'
    for i in range(2):
        (root / 'slots' / str(i)).mkdir(parents=True)
    from Cryptodome.PublicKey import ECC
    pin = tmp_path / 'ordinary.pem'
    pin.write_text(ECC.generate(curve='Ed25519').public_key().export_key(format='PEM'))
    monkeypatch.setenv('TENANT_SSO_PUBLIC_KEY_FILE', str(pin))
    monkeypatch.setenv('TENANT_ROOT', str(root))
    monkeypatch.setenv('TENANT_CAPACITY', '2')
    import tenant_storage
    verify = lambda path: int(path.name) + 1  # mount checks tested separately; only synthetic fixture
    monkeypatch.setattr(tenant_storage, 'QuotaSlots', lambda root, capacity: QuotaSlots(root, capacity=capacity, verify=verify))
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
        ta = await main.tenant_runtime.by_uid('account-a')
        tb = await main.tenant_runtime.by_uid('account-b')
        assert ta is not tb
        for tenant, name, data in [(ta, 'a', 'synthetic-A'), (tb, 'b', 'synthetic-B')]:
            d = info(name, 'same.txt')
            job = Path(tenant.config.DOWNLOAD_DIR) / '.jobs' / d.job_id
            job.mkdir(parents=True)
            (job / 'same.txt').write_text(data)
            (job / 'active.txt').write_text('partial')
            await tenant.queue.done.put(Download.record(d))
        old = info('old', 'old.txt', RETENTION_SECONDS+1)
        old_dir = Path(ta.config.DOWNLOAD_DIR) / '.jobs' / old.job_id
        old_dir.mkdir(parents=True)
        (old_dir / 'old.txt').write_text('expired')
        await ta.queue.done.put(Download.record(old))
        assert (await client.get('/history')).status == 401
        assert (await client.get('/download/' + 'a'*32 + '/same.txt')).status == 401
        for token, text, job_id in [(a1, 'synthetic-A','a'*32), (a2, 'synthetic-A','a'*32), (b, 'synthetic-B','b'*32)]:
            r = await client.get('/download/' + job_id + '/same.txt', headers=headers(token))
            assert r.status == 200
            assert await r.text() == text
            assert r.headers['Cache-Control'] == 'private, no-store'
            assert (await client.get('/download/' + job_id + '/active.txt', headers=headers(token))).status == 404
        assert (await client.get('/download/' + old.job_id + '/old.txt', headers=headers(a1))).status == 404
        for token, expected in [(a1, 'a'), (a2, 'a'), (b, 'b')]:
            r = await client.get('/history', headers=headers(token))
            assert r.status == 200
            data = json.loads(await r.text())
            assert [item['title'] for item in data['done'] ] == [expected]
        # Actual websocket clients, independently authorized and kept in
        # bounded revocation checks even when no download event is emitted.
        sa, sb = socketio.AsyncClient(reconnection=False), socketio.AsyncClient(reconnection=False)
        a_all, b_all = asyncio.Event(), asyncio.Event()
        received = {'a': [], 'b': []}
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
            await asyncio.wait_for(asyncio.gather(a_all.wait(), b_all.wait()), timeout=10)
            assert [row[1]['title'] for row in received['a'][0][1]] == ['a']
            assert [row[1]['title'] for row in received['b'][0][1]] == ['b']
            fake.principals.pop('a1')
            await asyncio.wait_for(a_disconnected.wait(), timeout=10)
            assert sb.connected
        finally:
            await asyncio.gather(sa.disconnect(), sb.disconnect())
        fake.principals['a1'] = Principal('account-a', 'key-a1', time.time()+3600)
        a1, _ = await main.tenant_sessions.accept_handle('a1')
        form = FormData()
        form.add_field('cookies', b'synthetic-cookie-fixture', filename='cookies.txt')
        assert (await client.post('/upload-cookies', data=form, headers=headers(a1, True))).status == 200
        assert json.loads(await (await client.get('/cookie-status', headers=headers(a2))).text())['has_cookies']
        assert not json.loads(await (await client.get('/cookie-status', headers=headers(b))).text())['has_cookies']
        # Exact own deletion with ordinary synthetic same-name data. No real external target.
        assert (await client.post('/delete', json={'ids': ['https://example.invalid/a'], 'where':'done','delete_files':True}, headers=headers(a2, True))).status == 200
        assert (await client.get('/download/' + 'a'*32 + '/same.txt', headers=headers(a1))).status == 404
        assert await (await client.get('/download/' + 'b'*32 + '/same.txt', headers=headers(b))).text() == 'synthetic-B'
        await ta.sweep()
        assert not old_dir.exists()
        assert (await client.get('/download/' + 'b'*32 + '/same.txt', headers=headers(a2))).status == 404
        fake.principals.pop('a1')
        assert (await client.get('/history', headers=headers(a1))).status == 401
        assert (await client.get('/history', headers=headers(a2))).status == 200
    sys.modules.pop(spec.name, None)
