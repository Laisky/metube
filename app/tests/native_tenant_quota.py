"""Opt-in native hard quota proof using isolated mounted synthetic filesystems.

Run as the MeTube service UID with a dedicated metadata mount and two mounted
256 MiB scratch slots. No external network or media; this is intentionally not
part of the ordinary pytest suite because ordinary directories are not quotas.
"""
from concurrent.futures import ThreadPoolExecutor
import errno
import os
from pathlib import Path
import sys

from tenant_storage import QuotaSlots, QUOTA_BYTES


def main(root):
    storage = QuotaSlots(root, capacity=2)
    first = storage.for_uid('synthetic-account-a')
    second = storage.for_uid('synthetic-account-b')
    assert first[1] != second[1]
    target = first[1] / 'temp'
    def writer(name):
        bytes_written = 0
        fail = False
        try:
            with open(target / name, 'wb', buffering=0) as f:
                for _ in range(192):
                    n = f.write(b'\0' * (1024 * 1024))
                    bytes_written += n
                    if n != 1024 * 1024:
                        fail = True
                        break
        except OSError as exc:
            assert exc.errno == errno.ENOSPC
            fail = True
        return bytes_written, fail
    with ThreadPoolExecutor(max_workers=2) as executor:
        result = list(executor.map(writer, ['one.bin', 'two.bin']))
    actual = sum(p.stat().st_size for p in target.iterdir())
    assert any(r[1] for r in result), result
    assert actual == sum(r[0] for r in result) <= QUOTA_BYTES, result
    (second[1] / 'download' / 'independent.txt').write_text('other account')
    storage.close()
    restarted = QuotaSlots(root, capacity=2)
    assert restarted.for_uid('synthetic-account-a') == first
    assert restarted.for_uid('synthetic-account-b') == second
    assert (second[1] / 'download' / 'independent.txt').read_text() == 'other account'
    print(f'Concurrent write proof: requested={384*1024*1024}, actual={actual}, hard_limit={QUOTA_BYTES}; separate account and durable registry restart PASS')
    restarted.close()


if __name__ == '__main__':
    main(Path(sys.argv[1]))
