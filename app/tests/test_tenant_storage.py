from types import SimpleNamespace
from pathlib import Path
import pytest
from aiohttp import web
from tenant_storage import DirectoryStorage, completed_file, expired, RETENTION_SECONDS


def test_hash_shards_restart_no_fixed_capacity(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    storage = DirectoryStorage(root)
    a, b = storage.for_identity("key:account-a:key-a1"), storage.for_identity("key:account-a:key-a2")
    assert a != b
    assert a[1] == root / a[0][:2] / a[0][2:4] / a[0]
    (a[1] / "download" / "file.txt").write_text("a")
    for i in range(128):
        storage.for_identity(f"synthetic-{i}")
    assert len(list(storage.iter_owners())) == 130
    with pytest.raises(ValueError, match="already in use"):
        DirectoryStorage(root)
    storage.close()
    restarted = DirectoryStorage(root)
    assert restarted.for_identity("key:account-a:key-a1") == a
    assert restarted.for_identity("key:account-a:key-a2") == b
    assert (a[1] / "download" / "file.txt").read_text() == "a"
    restarted.close()


def test_symlink_and_cross_shard_are_rejected(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    storage = DirectoryStorage(root)
    owner, data, _ = storage.for_identity("a")
    (data/"temp").rmdir()
    (data/"temp").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(web.HTTPServiceUnavailable):
        storage.for_owner(owner)
    storage.close()


def test_usage_counts_temp_download_state_and_rejects_unsafe_link(tmp_path):
    import os
    from tenant_storage import directory_usage, QUOTA_BYTES, available_bytes
    from unittest.mock import patch
    root = tmp_path / "data"
    root.mkdir()
    storage = DirectoryStorage(root)
    _, data, _ = storage.for_identity("a")
    (data/"download"/"a").write_bytes(b"abc")
    (data/"temp"/"b").write_bytes(b"12345")
    (data/"state"/"c").write_bytes(b"xy")
    assert directory_usage(data) == 10
    with patch("tenant_storage.os.statvfs", return_value=SimpleNamespace(f_bavail=100*1024**3, f_blocks=200*1024**3, f_frsize=1)):
        assert available_bytes(data) == QUOTA_BYTES-10
    with patch("tenant_storage.os.statvfs", return_value=SimpleNamespace(f_bavail=1, f_blocks=200*1024**3, f_frsize=1)):
        assert available_bytes(data) < 0
    (data/"temp"/"link").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="unsafe"):
        directory_usage(data)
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
