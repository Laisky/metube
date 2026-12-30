"""Bounded durable project-quota tenant storage for verified authority identities."""
from __future__ import annotations

import hashlib
import os
import re
import socket
import struct
import time
from pathlib import Path

from aiohttp import web

QUOTA_BYTES = 256 * 1024 * 1024
RETENTION_SECONDS = 7 * 24 * 3600
class ProjectQuotaStorage:
    """Dynamic bounded-pool tenant storage; no configured user/slot count.

    The local privileged allocator owns only project IDs and quota assignment.
    This unprivileged application owns the authenticated UID-to-owner mapping.
    It refuses an absent mount or allocator; it never substitutes a directory.
    """
    def __init__(self, root, *, allocator_socket, verify_mount=True, project_check=None):
        import fcntl
        self.root = Path(root).resolve(strict=True)
        self.allocator_socket = Path(allocator_socket)
        self._verify_mount_enabled = verify_mount
        self._project_check = project_check or self._read_project
        self.owner_root = self.root / "owners"
        if verify_mount and not self.root.is_mount():
            raise ValueError("dedicated tenant project-quota pool is not mounted")
        if self.owner_root.is_symlink() or not self.owner_root.is_dir():
            raise ValueError("missing dedicated tenant owner directory")
        self.device = self.root.stat().st_dev
        lock = self.root / ".runtime.lock"
        if lock.is_symlink() or not lock.is_file():
            raise ValueError("missing allocator runtime lock")
        self._lock = lock.open("rb")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self._request(b"PING\n") != b"OK\n":
                raise ValueError("tenant quota allocator is unavailable")
        except (OSError, ValueError):
            self._lock.close()
            raise ValueError("tenant quota allocator unavailable or storage already in use") from None

    def _request(self, request):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(str(self.allocator_socket))
            client.sendall(request)
            with client.makefile("rb") as response:
                return response.readline(64)

    @staticmethod
    def _read_project(path):
        import fcntl
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            data = bytearray(28)
            fcntl.ioctl(fd, 0x801c581f, data, True)
            flags, _, _, project, _, _ = struct.unpack("=IIIII8s", data)
            if not flags & 0x200:
                raise ValueError("project quota inheritance absent")
            return project
        finally:
            os.close(fd)

    def close(self):
        if hasattr(self, "_lock") and not self._lock.closed:
            self._lock.close()

    def __del__(self):
        self.close()

    @staticmethod
    def owner_id(uid: str) -> str:
        return hashlib.sha256(("metube-tenant-v1:" + uid).encode()).hexdigest()

    def for_uid(self, uid):
        return self.for_owner(self.owner_id(uid))

    def iter_owners(self):
        with os.scandir(self.owner_root) as entries:
            for entry in entries:
                if re.fullmatch("[0-9a-f]{64}", entry.name) and entry.is_dir(follow_symlinks=False):
                    yield entry.name

    def has_background_work(self, owner):
        # Empty registrations consume neither permanent workers nor periodic
        # quota-helper round trips. Only persisted queue/subscriptions/media
        # need a cold context; any unsafe path is sent through normal validation.
        base = self.owner_root / owner
        state = base / "state"
        if state.is_symlink():
            return True
        if any((state / name).exists() for name in
               ("queue.json", "pending.json", "completed.json", "subscriptions.json")):
            return True
        for path in (base / "download", base / "temp"):
            if path.is_symlink():
                return True
            if path.is_dir() and any(path.iterdir()):
                return True
        return False

    def for_owner(self, owner):
        if not isinstance(owner, str) or not re.fullmatch("[0-9a-f]{64}", owner):
            raise ValueError("invalid tenant owner")
        try:
            if self.root.stat().st_dev != self.device or (self._verify_mount_enabled and not self.root.is_mount()):
                raise ValueError("tenant quota mount changed")
            response = self._request(b"ALLOC " + owner.encode("ascii") + b"\n")
            match = re.fullmatch(rb"OK ([0-9]{1,10})\n", response)
            if not match:
                raise ValueError("tenant quota allocation unavailable")
            project = int(match.group(1))
            if not 0 < project <= 0x7fffffff:
                raise ValueError("invalid tenant project")
            base = self.owner_root / owner
            if base.is_symlink() or not base.is_dir() or base.stat().st_dev != self.device:
                raise ValueError("invalid tenant storage directory")
            if self._project_check(base) != project:
                raise ValueError("tenant project identity mismatch")
            state = base / "state"
            for child in (base / "download", base / "temp", state):
                child.mkdir(mode=0o700, exist_ok=True)
                if child.is_symlink() or child.stat().st_dev != self.device or self._project_check(child) != project:
                    raise ValueError("tenant directory not project confined")
            return owner, base, state
        except (ValueError, OSError):
            raise web.HTTPServiceUnavailable(reason="Tenant quota storage unavailable") from None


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
