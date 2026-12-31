"""Private, hash-sharded tenant storage for verified identities."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
import threading
import secrets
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
            self.blobs = BlobStore(self.root)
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


BLOB_CACHE_SECONDS = 3600
_BLOB_PATH = re.compile(r"([0-9a-f]{2})/([0-9a-f]{2})/([0-9a-f]{64})")


def blob_digest(relative):
    match = _BLOB_PATH.fullmatch(relative)
    if match:
        first, second, digest = match.groups()
        if first == digest[:2] and second == digest[2:4]:
            return digest
    return None


def _digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class BlobStore:
    """Immutable shared bytes; tenant-local hardlinks are logical references.

    The exclusive service runtime lock prevents another process from sharing
    this root. The lock here serializes publication and collection in-process.
    """
    def __init__(self, root):
        self.root = Path(root) / ".blobs"
        self.lock = threading.Lock()
        self._directory(self.root)

    @staticmethod
    def _directory(path):
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise ValueError("unsafe blob directory")

    def _path(self, digest):
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid blob digest")
        return self.root / digest[:2] / digest[2:4] / digest

    @staticmethod
    def _regular(path):
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("unsafe blob file")
        return st

    def publish(self, base, info):
        job_id = getattr(info, "job_id", None)
        if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
            raise ValueError("invalid job reference")
        job = Path(base) / ".jobs" / job_id
        if job.resolve() != job or not job.is_dir():
            raise ValueError("unsafe job directory")
        names = [getattr(info, "filename", None)]
        for attr in ("chapter_files", "subtitle_files"):
            names.extend(x.get("filename") for x in (getattr(info, attr, None) or []) if isinstance(x, dict))
        refs = {}
        for name in dict.fromkeys(x for x in names if x):
            source = job / name
            if source.resolve() != source or not source.is_relative_to(job):
                raise ValueError("unsafe job output")
            self._regular(source)
            digest = _digest_file(source)
            blob = self._path(digest)
            with self.lock:
                self._directory(blob.parent.parent)
                self._directory(blob.parent)
                if blob.exists():
                    self._regular(blob)
                    if _digest_file(blob) != digest:
                        raise ValueError("blob content mismatch")
                    if not os.path.samefile(source, blob):
                        tmp = source.parent / (".blob-" + secrets.token_hex(16))
                        try:
                            os.link(blob, tmp, follow_symlinks=False)
                            os.replace(tmp, source)
                        finally:
                            tmp.unlink(missing_ok=True)
                else:
                    source.chmod(0o400)
                    os.link(source, blob, follow_symlinks=False)
                refs[name] = digest
        return refs

    def get(self, relative):
        digest = blob_digest(relative)
        if not digest:
            return None
        path = self._path(digest)
        try:
            if path.resolve() != path:
                return None
            return path if self._regular(path).st_nlink > 1 else None
        except (OSError, ValueError):
            return None

    def collect(self, digests=None):
        with self.lock:
            paths = (self._path(d) for d in set(digests)) if digests is not None else self.root.glob("*/*/*")
            for path in paths:
                try:
                    if blob_digest(path.relative_to(self.root).as_posix()) and path.resolve() == path and self._regular(path).st_nlink == 1:
                        path.unlink()
                except (OSError, ValueError):
                    pass  # retry orphan collection on the periodic sweep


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
            if not stat.S_ISREG(st.st_mode) or (st.st_nlink != 1 and not entry.is_relative_to(Path(path) / "download" / ".jobs")):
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
