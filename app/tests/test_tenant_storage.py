from types import SimpleNamespace
from pathlib import Path
import pytest
from aiohttp import web
from tenant_storage import ProjectQuotaStorage, completed_file, expired, RETENTION_SECONDS
from project_quota_fixture import FakeAllocator


def test_dynamic_storage_same_uid_restart_no_fixed_capacity(tmp_path):
    root = tmp_path / "data"
    with FakeAllocator(root) as allocator:
        storage = allocator.storage()
        a, b = storage.for_uid("canonical-a"), storage.for_uid("canonical-b")
        assert a != b
        (a[1] / "download" / "file.txt").write_text("a")
        for i in range(128):
            storage.for_uid(f"synthetic-{i}")
        assert len(list(storage.iter_owners())) == 130
        with pytest.raises(ValueError, match="already in use"):
            allocator.storage()
        storage.close()
        restarted = allocator.storage()
        assert restarted.for_uid("canonical-a") == a
        assert restarted.for_uid("canonical-b") == b
        assert (a[1] / "download" / "file.txt").read_text() == "a"
        restarted.close()


def test_never_use_unmounted_quota_or_missing_allocator(tmp_path):
    root = tmp_path / "data"
    with FakeAllocator(root) as allocator:
        with pytest.raises(ValueError, match="dedicated"):
            ProjectQuotaStorage(root, allocator_socket=allocator.socket)
        with pytest.raises(ValueError, match="allocator"):
            ProjectQuotaStorage(root, allocator_socket=tmp_path/"missing.sock", verify_mount=False)
        storage = allocator.storage()
        owner, data, _ = storage.for_uid("a")
        (data/"temp").rmdir()
        (data/"temp").symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(web.HTTPServiceUnavailable):
            storage.for_owner(owner)
        storage.close()


def test_completed_file_boundary_and_expiry(tmp_path):
    base = tmp_path / 'download'
    base.mkdir()
    job_id = 'a' * 32
    job = base / '.jobs' / job_id
    job.mkdir(parents=True)
    (job / 'file.txt').write_text('owned')
    (job / 'active.txt').write_text('not completed')
    (tmp_path / 'other.txt').write_text('unowned')
    clock = lambda: RETENTION_SECONDS + 1
    info = SimpleNamespace(timestamp=2e9, filename='file.txt', folder='', job_id=job_id)
    queue = SimpleNamespace(done={'id': SimpleNamespace(info=info)})
    assert completed_file(queue, base, job_id + '/file.txt', now=clock) == job / 'file.txt'
    assert completed_file(queue, base, job_id + '/active.txt', now=clock) is None
    assert completed_file(queue, base, '../other.txt', now=clock) is None
    info.timestamp = 1e9
    assert expired(info, now=clock)
    assert completed_file(queue, base, job_id + '/file.txt', now=clock) is None
