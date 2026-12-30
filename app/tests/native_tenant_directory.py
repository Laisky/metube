"""Run against the built image as its unprivileged UID; no host mounts needed."""
import os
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
        storage.close()
        restarted = DirectoryStorage(root)
        assert restarted.for_identity("key:synthetic-owner:key-one") == a
        assert (a[1] / "download" / "x").read_bytes() == b"111"
        restarted.close()
    print("130 hash-sharded tenants, independent usage and restart PASS (unprivileged image)")

if __name__ == "__main__":
    main()
