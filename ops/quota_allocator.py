#!/usr/bin/env python3
"""Root-owned allocator for a dedicated ext4 project-quota pool.

Only a fixed-format, opaque owner ID is accepted over a local Unix socket.
The application cannot change quota limits, choose project IDs or supply paths.
No raw credentials or signed identities are handled here.
"""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import stat
import struct
import subprocess

OWNER = re.compile(r"[0-9a-f]{64}\Z")
QUOTA_KIB = 256 * 1024
QUOTA_INODES = 16384
PROJECT_INHERIT = 0x00000200
# Linux struct fsxattr: five u32 values and eight reserved bytes.
FSX = struct.Struct("=IIIII8s")
FS_IOC_FSGETXATTR = 0x801c581f
FS_IOC_FSSETXATTR = 0x401c5820
Q_GETQUOTA, Q_SETQUOTA, PRJQUOTA = 0x800007, 0x800008, 2
QIF_BLIMITS, QIF_ILIMITS = 1, 4


class Dqblk(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in (
        "bhard", "bsoft", "space", "ihard", "isoft", "inodes", "btime", "itime"
    )] + [("valid", ctypes.c_uint32)]


LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.quotactl.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
LIBC.quotactl.restype = ctypes.c_int


def quota(device: Path, project: int, *, assign=False) -> Dqblk:
    block = Dqblk()
    if assign:
        block.bhard, block.ihard = QUOTA_KIB, QUOTA_INODES
        block.valid = QIF_BLIMITS | QIF_ILIMITS
    operation = Q_SETQUOTA if assign else Q_GETQUOTA
    result = LIBC.quotactl((operation << 8) | PRJQUOTA,
                           os.fsencode(device), project, ctypes.byref(block))
    if result:
        raise OSError(ctypes.get_errno(), "project quota operation failed")
    return block


def project_attr(path: Path, project: int | None = None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        data = bytearray(FSX.size)
        fcntl.ioctl(fd, FS_IOC_FSGETXATTR, data, True)
        flags, extsize, nextents, current, cowextsize, reserved = FSX.unpack(data)
        if project is not None:
            data = FSX.pack(flags | PROJECT_INHERIT, extsize, nextents,
                            project, cowextsize, reserved)
            fcntl.ioctl(fd, FS_IOC_FSSETXATTR, data)
        return current, bool(flags & PROJECT_INHERIT)
    finally:
        os.close(fd)


def mounted_device(root: Path) -> Path:
    if root.is_symlink() or root.resolve(strict=True) != root or not root.is_mount():
        raise ValueError("dedicated pool mount required")
    result = subprocess.run(
        ["findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "--mountpoint", str(root)],
        capture_output=True, check=True, text=True,
    )
    source, kind, options = result.stdout.strip().split()
    device = Path(source)
    if kind != "ext4" or "prjquota" not in options.split(","):
        raise ValueError("ext4 project quotas are not mounted")
    if not stat.S_ISBLK(device.stat().st_mode):
        raise ValueError("pool source is not a block device")
    if root.stat().st_dev != device.stat().st_rdev:
        raise ValueError("pool device does not match mount")
    return device


class Allocator:
    def __init__(self, root: Path, worker_uid=1000, worker_gid=1000):
        self.root = root
        self.device = mounted_device(root)
        self.uid, self.gid = worker_uid, worker_gid
        if root.stat().st_uid != 0 or root.stat().st_mode & 0o022:
            raise ValueError("pool root must be root-owned and not worker-writable")
        self.owners = root / "owners"
        self.index = root / ".quota"
        for directory, mode in ((self.owners, 0o755), (self.index, 0o700)):
            directory.mkdir(mode=mode, exist_ok=True)
            if (directory.is_symlink() or not directory.is_dir()
                    or directory.stat().st_uid != 0
                    or directory.stat().st_mode & 0o022):
                raise ValueError("unsafe registry path")
            os.chmod(directory, mode)  # service UMask must not block worker traverse
        # Worker may lock but cannot replace this root-owned sentinel.
        lock = root / ".runtime.lock"
        lock_fd = os.open(lock, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o440)
        try:
            lock_stat = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid != 0 or lock_stat.st_nlink != 1:
                raise ValueError("unsafe runtime lock")
            os.fchown(lock_fd, 0, worker_gid)
            os.fchmod(lock_fd, 0o440)
        finally:
            os.close(lock_fd)
        guard_path = self.index / "allocator.lock"
        self.guard_fd = os.open(guard_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.guard_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        dbpath = self.index / "owners.sqlite3"
        if dbpath.is_symlink():
            raise ValueError("unsafe registry database")
        self.db = sqlite3.connect(dbpath, isolation_level=None, timeout=5)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS owners (project INTEGER PRIMARY KEY AUTOINCREMENT,"
            " owner TEXT NOT NULL UNIQUE CHECK(length(owner)=64))"
        )
        # Verify quota facility immediately, before listening for requests.
        quota(self.device, 0)

    def allocate(self, owner: str) -> int:
        if not isinstance(owner, str) or not OWNER.fullmatch(owner):
            raise ValueError("invalid owner")
        if mounted_device(self.root) != self.device:
            raise ValueError("quota pool changed")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT project FROM owners WHERE owner=?", (owner,)).fetchone()
            if row is None:
                if (self.owners / owner).exists() or (self.owners / owner).is_symlink():
                    raise ValueError("unregistered owner directory")
                project = self.db.execute("INSERT INTO owners(owner) VALUES (?)", (owner,)).lastrowid
            else:
                project = row[0]
            if not 0 < project <= 0x7fffffff:
                raise ValueError("project ID space exhausted")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        path = self.owners / owner
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir() or path.stat().st_dev != self.root.stat().st_dev:
            raise ValueError("unsafe owner directory")
        actual, inherit = project_attr(path)
        if actual != project or not inherit:
            if path.stat().st_uid != 0 or any(path.iterdir()) or actual not in (0, project):
                raise ValueError("owner directory project mismatch; refusing reassignment")
            project_attr(path, project)
        limit = quota(self.device, project)
        if limit.bhard != QUOTA_KIB or limit.ihard != QUOTA_INODES:
            if path.stat().st_uid != 0 or any(path.iterdir()):
                raise ValueError("existing tenant hard quota mismatch")
            quota(self.device, project, assign=True)
        check = quota(self.device, project)
        if project_attr(path) != (project, True) or (check.bhard, check.ihard) != (QUOTA_KIB, QUOTA_INODES):
            raise ValueError("project inheritance or quota verification failed")
        os.chown(path, self.uid, self.gid, follow_symlinks=False)
        os.chmod(path, 0o700)
        return project


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2.0)
        _pid, uid, _gid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != self.server.allocator.uid:
            return
        try:
            line = self.rfile.readline(72)
            if line == b"PING\n":
                if mounted_device(self.server.allocator.root) != self.server.allocator.device:
                    raise ValueError("pool changed")
                self.wfile.write(b"OK\n")
                return
            match = re.fullmatch(rb"ALLOC ([0-9a-f]{64})\n", line)
            if not match:
                raise ValueError("invalid request")
            project = self.server.allocator.allocate(match.group(1).decode("ascii"))
            self.wfile.write(f"OK {project}\n".encode("ascii"))
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            try:
                self.wfile.write(b"ERR\n")
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--worker-uid", default=1000, type=int)
    parser.add_argument("--worker-gid", default=1000, type=int)
    args = parser.parse_args()
    allocator = Allocator(args.root, args.worker_uid, args.worker_gid)
    parent = args.socket.parent
    if parent.is_symlink() or parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022:
        raise ValueError("unsafe socket parent")
    if args.socket.exists() or args.socket.is_symlink():
        if args.socket.is_symlink() or not stat.S_ISSOCK(args.socket.stat().st_mode):
            raise ValueError("unsafe socket path")
        # A stale socket may remain after abrupt shutdown; never remove a live listener.
        probe = socket.socket(socket.AF_UNIX)
        try:
            probe.connect(str(args.socket))
        except ConnectionRefusedError:
            args.socket.unlink()
        else:
            raise ValueError("allocator already running")
        finally:
            probe.close()
    with socketserver.UnixStreamServer(str(args.socket), Handler) as server:
        server.allocator = allocator
        os.chown(args.socket, 0, args.worker_gid)
        os.chmod(args.socket, 0o660)
        server.serve_forever()


if __name__ == "__main__":
    main()
