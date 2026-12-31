"""One process, bounded tenant queues and independently confined storage."""
from __future__ import annotations

import asyncio
import copy
import logging
import re
import shutil
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from aiohttp import web
from tenant_storage import QUOTA_BYTES, RETENTION_SECONDS, expired
from tenant_audit import UsageAudit
from ytdl import DownloadQueue
from subscriptions import SubscriptionManager

log = logging.getLogger(__name__)


class TenantLogFilter(logging.Filter):
    """Shared operator log contains event category, never tenant source data.

    Detailed errors remain in the authorized visitor's own queue. Upstream
    extractors can include arbitrary URLs/titles/paths in log and exception
    strings, so pattern-based redaction is not a reliable boundary.
    """
    def filter(self, record):
        # Stable source location and exception *type* remain actionable; do
        # not include exception text, arguments, stack or credential URLs.
        exc_type = record.exc_info[0].__name__ if record.exc_info else None
        record.msg = 'Tenant event: %s.%s%s'
        record.args = (record.name, record.funcName, f' ({exc_type})' if exc_type else '')
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


@dataclass
class Tenant:
    owner: str
    config: object
    queue: DownloadQueue
    subscriptions: SubscriptionManager
    audit: UsageAudit
    leases: int = 0
    touched: float = field(default_factory=time.monotonic)
    restoring: tuple = ()

    @property
    def cookies_path(self):
        return str(Path(self.config.STATE_DIR) / 'cookies.txt')

    async def sweep(self):
        try:
            await self.audit.reconcile(entry.info for queue in (self.queue.queue, self.queue.pending, self.queue.done) for _, entry in queue.items())
        except (ValueError, OSError):
            log.warning("Tenant usage projection unavailable, continuing retention cleanup")
        old = [key for key, entry in self.queue.done.items() if expired(entry.info)]
        if old:
            await self.queue.clear(old, delete_files=True)
        old = [key for q in (self.queue.queue, self.queue.pending)
               for key, entry in q.items() if expired(entry.info)]
        if old:
            await self.queue.cancel(old)
        # Objects and scratch paths are per-job. Never remove directories for
        # currently tracked work; stale orphan directories can be collected
        # even while a different job is active.
        tracked = {getattr(entry.info, 'job_id', None) for queue in (self.queue.queue, self.queue.pending, self.queue.done)
                   for _, entry in queue.items()}
        cutoff = time.time() - RETENTION_SECONDS
        for root in (Path(self.config.DOWNLOAD_DIR) / '.jobs', Path(self.config.TEMP_DIR)):
            if not root.is_dir():
                continue
            for path in root.iterdir():
                if (re.fullmatch(r'[0-9a-f]{32}', path.name) and path.name not in tracked
                        and path.is_dir() and not path.is_symlink() and path.stat().st_ctime <= cutoff):
                    shutil.rmtree(path)



class TenantRuntime:
    def __init__(self, config, storage, notifier_factory, sub_notifier_factory, *, max_active_contexts=32):
        self.config = config
        self.storage = storage
        self.notifier_factory = notifier_factory
        self.sub_notifier_factory = sub_notifier_factory
        self.tenants: dict[str, Tenant] = {}
        self._init_lock = asyncio.Lock()
        self.download_gate = asyncio.Semaphore(config.MAX_CONCURRENT_DOWNLOADS)
        self.metadata_gate = asyncio.Semaphore(4)
        self._sweep_task = None
        self.max_active_contexts = max_active_contexts
        if max_active_contexts < 2:
            raise ValueError('active context budget must be at least two')

    async def ensure_identity(self, identity):
        # Registration is independent of active worker/context capacity.
        await asyncio.to_thread(self.storage.for_identity, identity)

    @asynccontextmanager
    async def lease_identity(self, identity):
        async with self.lease_owner(self.storage.owner_id(identity)) as tenant:
            yield tenant

    @asynccontextmanager
    async def lease_owner(self, owner):
        async with self._init_lock:
            tenant = await self._load_owner_locked(owner)
            tenant.leases += 1
            tenant.touched = time.monotonic()
        try:
            yield tenant
        finally:
            tenant.leases -= 1
            tenant.touched = time.monotonic()

    @staticmethod
    def _idle(tenant):
        q, subs = tenant.queue, tenant.subscriptions
        return (not tenant.leases and not any(not task.done() for task in tenant.restoring)
                and not q._adds_in_flight and not q._scheduled_probe_active
                and all(entry.info.status == "scheduled" for _, entry in q.queue.items())
                and not subs._checks_in_flight and not subs._pending_urls)

    async def _close_context(self, tenant, *, shutdown=False):
        tasks = [task for task in (tenant.subscriptions._loop_task, tenant.queue._live_monitor_task)
                 if task is not None]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if shutdown:
            tenant.queue.close()
        else:
            await asyncio.to_thread(tenant.queue.close)

    async def _load_owner_locked(self, owner):
        if owner in self.tenants:
            return self.tenants[owner]
        if len(self.tenants) >= self.max_active_contexts:
            # Idle state is durable; do not evict requests, imports, queued
            # jobs or active subscription checks. A full working set is a
            # transient busy response, never a registration limit.
            candidates = [t for t in self.tenants.values() if self._idle(t)]
            if not candidates:
                raise web.HTTPServiceUnavailable(reason='Tenant workers busy; retry shortly', headers={'Retry-After': '2'})
            victim = min(candidates, key=lambda t: t.touched)
            self.tenants.pop(victim.owner)
            await self._close_context(victim)
        _, data, state = await asyncio.to_thread(self.storage.for_owner, owner)
        cfg = copy.deepcopy(self.config)
        cfg.DOWNLOAD_DIR = cfg.AUDIO_DOWNLOAD_DIR = str(data / 'download')
        cfg.TEMP_DIR = str(data / 'temp')
        cfg.STATE_DIR = str(state)
        cfg.DELETE_FILE_ON_TRASHCAN = 'true'
        cfg.CLEAR_COMPLETED_AFTER = 0
        cfg.DOWNLOAD_DIRS_INDEXABLE = False
        cfg.ALLOW_PRIVATE_ADDRESSES = False
        cfg.ALLOW_YTDL_OPTIONS_OVERRIDES = False
        cfg.MAX_CONCURRENT_DOWNLOADS = 1
        cfg.YTDL_OPTIONS.pop('cookiefile', None)
        cfg._loaded_ytdl_options.pop('cookiefile', None)
        cfg.YTDL_OPTIONS['max_filesize'] = QUOTA_BYTES
        cookie_path = state / 'cookies.txt'
        if cookie_path.is_file():
            cfg.set_runtime_override('cookiefile', str(cookie_path))
        audit = UsageAudit(state)
        queue = DownloadQueue(cfg, self.notifier_factory(owner), tenant_global_semaphore=self.download_gate, tenant_job_limit=64, tenant_usage_audit=audit, tenant_blob_store=self.storage.blobs)
        subscriptions = SubscriptionManager(cfg, queue, self.sub_notifier_factory(owner), metadata_gate=self.metadata_gate, max_subscriptions=8)
        tenant = Tenant(owner, cfg, queue, subscriptions, audit)
        await audit.reconcile(info for q in (queue.queue, queue.pending, queue.done) for _, info in q.saved_items())
        self.tenants[owner] = tenant
        tenant.restoring = tuple(await queue.initialize() or ())
        # Subscriptions are driven by the single fair background scanner.
        return tenant

    async def startup(self):
        # No eager materialization of every registered account.
        self._sweep_task = asyncio.create_task(self._periodic_sweep())

    async def _scan_owner(self, owner):
        try:
            async with self.lease_owner(owner) as tenant:
                if any(not task.done() for task in tenant.restoring):
                    return  # keep restoration authoritative before sweeping
                await tenant.sweep()
                await tenant.subscriptions.run_due_checks()
        except (web.HTTPServiceUnavailable, OSError, ValueError):
            log.warning("Tenant background work deferred")

    async def sweep(self):
        # Iterate lazily; bound simultaneous scans without a task per owner.
        # When the active-context budget is saturated, retry on the next pass.
        batch = []
        for owner in self.storage.iter_owners():
            try:
                if owner not in self.tenants and not self.storage.has_background_work(owner):
                    continue
            except OSError:
                log.warning("Tenant background work inspection deferred")
                continue
            batch.append(owner)
            if len(batch) == 4:
                await asyncio.gather(*(self._scan_owner(o) for o in batch))
                batch.clear()
                await asyncio.sleep(0)
        if batch:
            await asyncio.gather(*(self._scan_owner(o) for o in batch))
        await asyncio.to_thread(self.storage.blobs.collect)

    async def _periodic_sweep(self):
        while True:
            try:
                await self.sweep()
            except OSError:
                log.warning('Tenant scanner temporarily unavailable')
            await asyncio.sleep(60)

    async def shutdown(self):
        if self._sweep_task:
            self._sweep_task.cancel()
            await asyncio.gather(self._sweep_task, return_exceptions=True)
        for tenant in tuple(self.tenants.values()):
            for task in tenant.restoring:
                if not task.done():
                    task.cancel()
            if tenant.restoring:
                await asyncio.gather(*tenant.restoring, return_exceptions=True)
            await self._close_context(tenant, shutdown=True)
        self.storage.close()
