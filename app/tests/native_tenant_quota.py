"""Actual ext4 project-quota acceptance; run as the unprivileged service UID."""
from concurrent.futures import ThreadPoolExecutor
import errno
import os
from pathlib import Path
import sys

from tenant_storage import ProjectQuotaStorage, QUOTA_BYTES


def main(root, allocator_socket):
    storage = ProjectQuotaStorage(root, allocator_socket=allocator_socket)
    registered = [storage.for_uid(f"synthetic-{i}") for i in range(128)]
    assert len(set(tenant[0] for tenant in registered)) == 128
    assert len(list(storage.iter_owners())) == 128
    first, second = registered[:2]
    target = first[1] / "temp"

    def writer(name):
        written, limited = 0, False
        try:
            with (target/name).open("wb", buffering=0) as f:
                for _ in range(192):
                    n = f.write(bytes(1024*1024))
                    written += n
                    if n != 1024*1024:
                        limited = True
                        break
        except OSError as exc:
            assert exc.errno == errno.EDQUOT
            limited = True
        return written, limited
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(writer, ["one.bin", "two.bin"]))
    actual = sum(p.stat().st_size for p in target.iterdir())
    assert any(r[1] for r in results)
    assert actual == sum(r[0] for r in results) <= QUOTA_BYTES
    (second[1]/"download"/"independent.txt").write_text("other owner")
    (registered[-1][1]/"download"/"another.txt").write_text("tenant 128")
    try:
        os.link(second[1]/"download"/"independent.txt", first[1]/"download"/"cross-link")
    except OSError as exc:
        assert exc.errno == errno.EXDEV
    else:
        raise AssertionError("cross-project link accepted")
    storage.close()
    restarted = ProjectQuotaStorage(root, allocator_socket=allocator_socket)
    assert restarted.for_uid("synthetic-0") == first
    assert restarted.for_uid("synthetic-1") == second
    assert (second[1]/"download"/"independent.txt").read_text() == "other owner"
    print(f"128 distinct dynamic tenants, concurrent writers {actual}/{QUOTA_BYTES} bytes, independent quota, cross-project link denied, restart PASS")
    restarted.close()

if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
