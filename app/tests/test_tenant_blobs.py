import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from tenant_storage import DirectoryStorage, directory_usage


def test_distinct_tenants_share_immutable_bytes_and_own_references(tmp_path):
    store = DirectoryStorage(tmp_path)
    _, a, _ = store.for_identity("key:a:one")
    _, b, _ = store.for_identity("key:b:two")
    payload = b"synthetic content"
    digest = hashlib.sha256(payload).hexdigest()
    public = digest[:2] + "/" + digest[2:4] + "/" + digest
    refs = []
    for base, name, job_id in ((a, "private-a.mp4", "a"*32), (b, "private-b.mp4", "b"*32)):
        directory = base / "download" / ".jobs" / job_id
        directory.mkdir(parents=True)
        file = directory / name
        file.write_bytes(payload)
        info = SimpleNamespace(job_id=job_id, filename=name)
        assert store.blobs.publish(base / "download", info) == {name: digest}
        refs.append(file)
        assert directory_usage(base) == len(payload)
    blob = store.blobs.get(public)
    assert blob == tmp_path / ".blobs" / public
    assert blob.read_bytes() == payload
    assert len({p.stat().st_ino for p in [blob, *refs]}) == 1
    assert blob.stat().st_nlink == 3
    assert store.blobs.get("ff/" + public[3:]) is None
    assert store.blobs.get("../" + public) is None
    assert store.blobs.get("00/00/" + "0"*64) is None
    refs[0].unlink()
    store.blobs.collect([digest])
    assert store.blobs.get(public) == blob
    assert directory_usage(a) == 0 and directory_usage(b) == len(payload)
    refs[1].unlink()
    store.blobs.collect()
    assert not blob.exists()
    assert store.blobs.get(public) is None
    store.close()


def test_publish_rejects_symlink_traversal_and_corrupt_blob(tmp_path):
    store = DirectoryStorage(tmp_path)
    _, a, _ = store.for_identity("key:a:one")
    job = a / "download" / ".jobs" / ("a"*32)
    job.mkdir(parents=True)
    (job / "f").write_bytes(b"safe")
    info = SimpleNamespace(job_id="a"*32, filename="f")
    digest = store.blobs.publish(a / "download", info)["f"]
    (job / "link").symlink_to(job / "f")
    for name in ("../outside", "link"):
        with pytest.raises(ValueError):
            store.blobs.publish(a / "download", SimpleNamespace(job_id="a"*32, filename=name))
    blob = store.blobs.get(digest[:2] + "/" + digest[2:4] + "/" + digest)
    blob.chmod(0o600)
    blob.write_bytes(b"evil")
    (job / "duplicate").write_bytes(b"safe")
    with pytest.raises(ValueError, match="content mismatch"):
        store.blobs.publish(a / "download", SimpleNamespace(job_id="a"*32, filename="duplicate"))
    store.close()
