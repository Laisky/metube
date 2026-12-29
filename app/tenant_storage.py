"""Bounded durable tenant storage. Only verified authority UIDs allocate slots."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

from aiohttp import web

QUOTA_BYTES = 256 * 1024 * 1024
RETENTION_SECONDS = 7 * 24 * 3600
METADATA_BYTES_PER_TENANT = 32 * 1024 * 1024


def _verify_slot(path: Path) -> int:
    # The application never provisions privileged mounts. Operator allocates
    # dedicated persistent filesystems outside the service, with no more than
    # 256 MiB available to media and temp data combined. Do not silently use
    # a plain directory if a mount vanished after a host reboot.
    if not path.is_mount() or path.is_symlink():
        raise ValueError("tenant data slot is not a dedicated mounted filesystem")
    stat = os.statvfs(path)
    if stat.f_blocks * stat.f_frsize > QUOTA_BYTES:
        raise ValueError("tenant data slot exceeds the configured hard quota")
    return path.stat().st_dev


def _atomic_json(path: Path, value: dict) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.owners-', text=True)
    try:
        with os.fdopen(fd, 'w') as file:
            json.dump(value, file, separators=(',', ':'), sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


class QuotaSlots:
    def __init__(self, root, *, capacity=8, verify=_verify_slot):
        if not 1 <= capacity <= 64:
            raise ValueError("tenant capacity must be between 1 and 64")
        if os.name != "posix":
            raise ValueError("Tenant storage requires Linux filesystem quotas")
        import fcntl
        self.root = Path(root).resolve(strict=True)
        if verify is _verify_slot:
            if not self.root.is_mount():
                raise ValueError('tenant metadata root must be a dedicated mounted filesystem')
            stat = os.statvfs(self.root)
            if stat.f_blocks * stat.f_frsize > capacity * METADATA_BYTES_PER_TENANT + 8 * 1024 * 1024:
                raise ValueError('tenant metadata root exceeds the bounded filesystem capacity')
        self._lock = open(self.root / '.registry.lock', 'a+b')
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lock.close()
            raise ValueError('tenant storage is already in use by another instance') from None
        self.index = self.root / 'owners.json'
        self.state_root = self.root / 'state'
        self.state_root.mkdir(mode=0o700, exist_ok=True)
        if self.state_root.is_symlink():
            raise ValueError("tenant state root must not be a symlink")
        self.slots = {str(i): self.root / 'slots' / str(i) for i in range(capacity)}
        self.verify = verify
        devices = [verify(p) for p in self.slots.values()]
        if len(set(devices)) != len(devices) or (verify is _verify_slot and self.root.stat().st_dev in devices):
            raise ValueError("tenant data slots must use separate devices")
        if self.index.is_symlink():
            raise ValueError("tenant index must not be a symlink")
        self.owners = json.loads(self.index.read_text()) if self.index.exists() else {}
        if (not isinstance(self.owners, dict) or len(set(self.owners.values())) != len(self.owners)
                or any(k not in self.slots or not isinstance(v, str) or len(v) != 64
                       for k, v in self.owners.items())):
            raise ValueError("invalid tenant owner index")
        for slot, path in self.slots.items():
            if slot not in self.owners and any(x.name != 'lost+found' for x in path.iterdir()):
                raise ValueError("unassigned tenant slot contains data; operator recovery required")

    def __del__(self):
        if hasattr(self, "_lock"):
            self.close()

    def close(self):
        if not self._lock.closed:
            self._lock.close()

    @staticmethod
    def owner_id(uid: str) -> str:
        return hashlib.sha256(('metube-tenant-v1:' + uid).encode()).hexdigest()

    def for_uid(self, uid: str) -> tuple[str, Path, Path]:
        return self.for_owner(self.owner_id(uid))

    def for_owner(self, owner: str) -> tuple[str, Path, Path]:
        slot = next((k for k, v in self.owners.items() if v == owner), None)
        if slot is None:
            slot = next((k for k in self.slots if k not in self.owners), None)
            if slot is None:
                raise web.HTTPServiceUnavailable(reason="Tenant storage capacity reached")
            if any(x.name != 'lost+found' for x in self.slots[slot].iterdir()) or (self.state_root / slot).exists():
                raise web.HTTPServiceUnavailable(reason="Tenant storage unavailable")
            self.verify(self.slots[slot])
            proposed = dict(self.owners, **{slot: owner})
            _atomic_json(self.index, proposed)
            self.owners = proposed
        data = self.slots[slot]
        self.verify(data)
        state = self.state_root / slot
        for p in (data / 'download', data / 'temp', state):
            p.mkdir(mode=0o700, exist_ok=True)
            if p.is_symlink():
                raise ValueError("tenant storage subdirectory must not be a symlink")
        return owner, data, state


def expired(info, *, now=time.time) -> bool:
    """Measured from persisted enqueue time: conservative upper retention bound."""
    timestamp = getattr(info, 'timestamp', None)
    if not isinstance(timestamp, (int, float)) or not 0 < timestamp < 1e21:
        return True
    return now() - timestamp / 1e9 >= RETENTION_SECONDS


def completed_file(queue, base: Path, relative: str, *, now=time.time) -> Path | None:
    """Only immutable, fresh, tenant-local completed objects are downloadable."""
    job_id, sep, filename = relative.partition('/')
    if not sep or not re.fullmatch(r'[0-9a-f]{32}', job_id) or not filename or filename.startswith('/'):
        return None
    root = (base / '.jobs' / job_id).resolve()
    target = (root / filename).resolve()
    if not root.is_relative_to(base.resolve()) or not target.is_relative_to(root) or not target.is_file():
        return None
    for _, entry in queue.done.items():
        info = entry.info
        if getattr(info, 'job_id', None) != job_id or expired(info, now=now):
            continue
        names = [getattr(info, 'filename', None)]
        for attr in ('chapter_files', 'subtitle_files'):
            names.extend(x.get('filename') for x in (getattr(info, attr, None) or []) if isinstance(x, dict))
        for name in names:
            if isinstance(name, str) and (root / name).resolve() == target:
                if target.stat().st_size <= QUOTA_BYTES:
                    return target
    return None
