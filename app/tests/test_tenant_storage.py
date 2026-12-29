from types import SimpleNamespace
from pathlib import Path
import pytest
from aiohttp import web
from tenant_storage import QuotaSlots, completed_file, expired, RETENTION_SECONDS


def root_fixture(tmp_path):
    root = tmp_path / 'data'
    for i in range(2):
        (root / 'slots' / str(i)).mkdir(parents=True)
    return root


def fixture_verify(p):
    return int(p.name) + 1


def test_storage_slots_same_uid_restart_and_capacity(tmp_path):
    root = root_fixture(tmp_path)
    storage = QuotaSlots(root, capacity=2, verify=fixture_verify)
    a = storage.for_uid('canonical-a')
    b = storage.for_uid('canonical-b')
    assert a != b
    (a[1] / 'download' / 'file.txt').write_text('a')
    with pytest.raises(ValueError, match='already in use'):
        QuotaSlots(root, capacity=2, verify=fixture_verify)
    storage.close()
    restarted = QuotaSlots(root, capacity=2, verify=fixture_verify)
    assert restarted.for_uid('canonical-a') == a
    assert restarted.for_uid('canonical-b') == b
    with pytest.raises(web.HTTPServiceUnavailable):
        restarted.for_uid('canonical-c')


def test_never_use_unmounted_quota_or_unknown_contents(tmp_path):
    root = root_fixture(tmp_path)
    with pytest.raises(ValueError, match='dedicated'):
        QuotaSlots(root, capacity=2)
    (root / 'slots' / '1' / 'legacy.txt').write_text('preserve')
    with pytest.raises(ValueError, match='operator recovery'):
        QuotaSlots(root, capacity=2, verify=fixture_verify)
    assert (root / 'slots' / '1' / 'legacy.txt').read_text() == 'preserve'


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
