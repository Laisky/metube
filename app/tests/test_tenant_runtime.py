"""Runtime capacity is operational, never a fixed registered-user count."""
from types import SimpleNamespace
from tenant_runtime import TenantRuntime

def context(statuses=(), *, leases=0, probe=False, adds=0, checks=()):
    queue = SimpleNamespace(_adds_in_flight=adds, _scheduled_probe_active=probe,
        queue={str(i):SimpleNamespace(info=SimpleNamespace(status=s)) for i,s in enumerate(statuses)})
    subscriptions=SimpleNamespace(_checks_in_flight=set(checks), _pending_urls=set())
    return SimpleNamespace(queue=queue, subscriptions=subscriptions, leases=leases, restoring=())

def test_scheduled_cold_tenant_is_evictable_but_inflight_or_queued_work_never_is():
    assert TenantRuntime._idle(context())
    assert TenantRuntime._idle(context(["scheduled", "scheduled"]))
    assert not TenantRuntime._idle(context(["scheduled"], probe=True))
    assert not TenantRuntime._idle(context(["scheduled","queued"]))
    assert not TenantRuntime._idle(context(["downloading"]))
    assert not TenantRuntime._idle(context(leases=1))
    assert not TenantRuntime._idle(context(adds=1))
    assert not TenantRuntime._idle(context(checks=["feed"]))


import asyncio
from unittest.mock import AsyncMock
import pytest
from ytdl import DownloadQueue

@pytest.mark.asyncio
async def test_tenant_quota_stops_overrun_and_does_not_publish_artifacts():
    class Writer:
        def __init__(self):
            self.info=SimpleNamespace(status='finished', msg=None, filename='over-limit.mp4', size=999, chapter_files=['x'], subtitle_files=['y'])
            self.ytdl_opts={}
            self.killed=asyncio.Event()
        async def start(self, *_):
            await self.killed.wait()
        def _kill_if_alive(self):
            self.killed.set()
    queue=DownloadQueue.__new__(DownloadQueue)
    queue.notifier=None
    queue._download_executor=None
    queue._tenant_available=AsyncMock(side_effect=[100,-1])
    writer=Writer()
    await queue._run_tenant_download(writer)
    assert writer.killed.is_set()
    assert writer.ytdl_opts['max_filesize']==100
    assert writer.info.status=='error'
    assert writer.info.filename is None
    assert writer.info.chapter_files == writer.info.subtitle_files == []

@pytest.mark.asyncio
async def test_tenant_quota_checks_final_usage_even_for_fast_download():
    queue=DownloadQueue.__new__(DownloadQueue)
    queue.notifier=None
    queue._download_executor=None
    queue._tenant_available=AsyncMock(side_effect=[100,-1])
    writer=SimpleNamespace(info=SimpleNamespace(status='finished', filename='x'),ytdl_opts={},start=AsyncMock(),_kill_if_alive=lambda:None)
    await queue._run_tenant_download(writer)
    assert writer.info.status=='error' and writer.info.filename is None

@pytest.mark.asyncio
async def test_tenant_quota_denies_admission_when_full():
    queue=DownloadQueue.__new__(DownloadQueue)
    queue.notifier=None
    queue._download_executor=None
    queue._tenant_available=AsyncMock(return_value=0)
    writer=SimpleNamespace(info=SimpleNamespace(status='queued'),ytdl_opts={},start=AsyncMock())
    await queue._run_tenant_download(writer)
    writer.start.assert_not_awaited()
    assert writer.info.status=='error'


@pytest.mark.asyncio
async def test_real_aggregate_bytes_overrun_rejects_and_removes_only_current_job(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path
    import tenant_storage

    root=tmp_path / "tenants"
    root.mkdir()
    storage=tenant_storage.DirectoryStorage(root)
    _, data, state=storage.for_identity("key:owner:one")
    _, other, _=storage.for_identity("key:owner:two")
    monkeypatch.setattr(tenant_storage.os, 'statvfs', lambda _: SimpleNamespace(f_bavail=100*1024**3, f_blocks=200*1024**3, f_frsize=1))
    retained=data/"download"/"retained"
    with retained.open("wb") as f:
        f.truncate(200*1024**2)
    (other/"download"/"other-file").write_bytes(b"other")
    job_id="a"*32
    download_path=data/"download"/".jobs"/job_id
    temp_path=data/"temp"/job_id
    download_path.mkdir(parents=True)
    temp_path.mkdir()

    class Writer:
        def __init__(self):
            self.info=SimpleNamespace(status='finished', filename='file', job_id=job_id)
            self.ytdl_opts={}
            self.killed=asyncio.Event()
        async def start(self,*_):
            # Sparse fixture exercises real logical byte accounting without
            # consuming hundreds of megabytes of developer disk space.
            with (temp_path/"partial").open("wb") as f:
                f.truncate(60*1024**2)
            await self.killed.wait()
        def _kill_if_alive(self):
            self.killed.set()

    queue=DownloadQueue.__new__(DownloadQueue)
    queue.notifier=None
    queue.config=SimpleNamespace(STATE_DIR=str(state),DOWNLOAD_DIR=str(data/"download"),TEMP_DIR=str(data/"temp"))
    queue._tenant_limit=64
    writer=Writer()
    with ThreadPoolExecutor(max_workers=1) as executor:
        queue._download_executor=executor
        await asyncio.wait_for(queue._run_tenant_download(writer),timeout=5)
    assert writer.killed.is_set() and writer.info.status=="error"
    assert writer.ytdl_opts["max_filesize"]==56*1024**2
    assert tenant_storage.directory_usage(data)>tenant_storage.QUOTA_BYTES
    queue._remove_tenant_job(writer.info)
    assert not temp_path.exists() and not download_path.exists()
    assert tenant_storage.directory_usage(data)==200*1024**2
    assert (other/"download"/"other-file").read_bytes()==b"other"
    storage.close()
