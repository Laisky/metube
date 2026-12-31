"""Run against the built image as its unprivileged UID; no host mounts needed."""
import os
import hashlib
from types import SimpleNamespace
from pathlib import Path
import tempfile
from tenant_storage import DirectoryStorage, directory_usage

def main():
    assert os.geteuid() == 1000
    with tempfile.TemporaryDirectory() as root:
        storage = DirectoryStorage(root)
        a = storage.for_identity("key:synthetic-owner:key-one")
        b = storage.for_identity("key:synthetic-owner:key-two")
        for i in range(128):
            storage.for_identity(f"key:synthetic-owner:{i}")
        assert len(list(storage.iter_owners())) == 130
        assert a[1] == Path(root) / a[0][:2] / a[0][2:4] / a[0]
        (a[1] / "download" / "x").write_bytes(b"111")
        (a[1] / "temp" / "x").write_bytes(b"22")
        (a[1] / "state" / "x").write_bytes(b"3")
        assert directory_usage(a[1]) == 6
        assert directory_usage(b[1]) == 0
        media = b"identical bytes"
        digest = hashlib.sha256(media).hexdigest()
        relative = digest[:2] + "/" + digest[2:4] + "/" + digest
        files = []
        for tenant, name, job_id in ((a, "a.mp4", "a"*32), (b, "b.mp4", "b"*32)):
            job = tenant[1] / "download" / ".jobs" / job_id
            job.mkdir(parents=True)
            file = job / name
            file.write_bytes(media)
            assert storage.blobs.publish(tenant[1] / "download", SimpleNamespace(job_id=job_id, filename=name)) == {name: digest}
            files.append(file)
        blob = storage.blobs.get(relative)
        assert blob.read_bytes() == media
        assert len({p.stat().st_ino for p in [blob, *files]}) == 1
        assert directory_usage(a[1]) == 6 + len(media) and directory_usage(b[1]) == len(media)
        files[0].unlink()
        storage.blobs.collect([digest])
        assert storage.blobs.get(relative) == blob
        storage.close()
        restarted = DirectoryStorage(root)
        assert restarted.for_identity("key:synthetic-owner:key-one") == a
        assert (a[1] / "download" / "x").read_bytes() == b"111"
        assert restarted.blobs.get(relative) == blob
        files[1].unlink()
        restarted.blobs.collect()
        assert restarted.blobs.get(relative) is None
        restarted.close()
    print("130 hash-sharded tenants, independent usage, SHA256 dedup, reference deletion and restart PASS (unprivileged image)")

if __name__ == "__main__":
    main()
