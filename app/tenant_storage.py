"""Private, hash-sharded tenant storage for verified identities."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from pathlib import Path

from aiohttp import web

QUOTA_BYTES = 256 * 1024 * 1024
RETENTION_SECONDS = 7 * 24 * 3600
class DirectoryStorage:
    """Hash-sharded, persistent tenant directories under a single private root."""

    def __init__(self, root):
        import fcntl
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("missing tenant storage root")
        self.device = self.root.stat().st_dev
        lock = self.root / ".runtime.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self._lock = os.fdopen(fd, "rb")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lock.close()
            raise ValueError("tenant storage is already in use") from None

    def close(self):
        if hasattr(self, "_lock") and not self._lock.closed:
            self._lock.close()

    def __del__(self):
        self.close()

    @staticmethod
    def owner_id(identity: str) -> str:
        return hashlib.sha256(identity.encode()).hexdigest()

    def for_identity(self, identity):
        return self.for_owner(self.owner_id(identity))

    def _base(self, owner):
        if not isinstance(owner, str) or not re.fullmatch("[0-9a-f]{64}", owner):
            raise ValueError("invalid tenant owner")
        return self.root / owner[:2] / owner[2:4] / owner

    def _directory(self, path):
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir() or path.stat().st_dev != self.device:
            raise ValueError("invalid tenant storage directory")

    def iter_owners(self):
        def directories(path, width):
            with os.scandir(path) as entries:
                for entry in entries:
                    if re.fullmatch(f"[0-9a-f]{{{width}}}", entry.name) and entry.is_dir(follow_symlinks=False):
                        yield entry
        for first in directories(self.root, 2):
            for second in directories(first.path, 2):
                for entry in directories(second.path, 64):
                    if entry.name[:4] == first.name + second.name:
                        yield entry.name

    def has_background_work(self, owner):
        base = self._base(owner)
        state = base / "state"
        if state.is_symlink():
            return True
        if any((state / name).exists() for name in
               ("queue.json", "pending.json", "completed.json", "subscriptions.json")):
            return True
        for path in (base / "download", base / "temp"):
            if path.is_symlink() or (path.is_dir() and any(path.iterdir())):
                return True
        return False

    def for_owner(self, owner):
        try:
            if self.root.stat().st_dev != self.device:
                raise ValueError("tenant storage device changed")
            base = self._base(owner)
            for directory in (base.parent.parent, base.parent, base, base / "download", base / "temp", base / "state"):
                self._directory(directory)
            return owner, base, base / "state"
        except (ValueError, OSError):
            raise web.HTTPServiceUnavailable(reason="Tenant storage unavailable") from None


def directory_usage(path):
    """Logical bytes, including temporary and metadata files. Never follow links."""
    total = 0
    count = 0
    def fail(error):
        raise error
    for root, directories, files in os.walk(path, followlinks=False, onerror=fail):
        for name in (*directories, *files):
            count += 1
            if count > 32768:
                raise ValueError("tenant storage file count exceeds limit")
            entry = Path(root) / name
            try:
                st = entry.lstat()
            except FileNotFoundError:
                continue  # worker may atomically replace a state or partial file
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("unsafe tenant storage entry")
            total += st.st_size
    return total


def available_bytes(path, *, min_free=20 * 1024**3):
    fs = os.statvfs(path)
    free = fs.f_bavail * fs.f_frsize
    floor = max(min_free, fs.f_blocks * fs.f_frsize // 5)
    return min(QUOTA_BYTES - directory_usage(path), free - floor)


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
