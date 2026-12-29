"""One process, bounded tenant queues and independently confined storage."""
from __future__ import annotations

import asyncio
import copy
import logging
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from tenant_storage import QuotaSlots, QUOTA_BYTES, RETENTION_SECONDS, expired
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
    def __init__(self, config, storage: QuotaSlots, notifier_factory, sub_notifier_factory):
        self.config = config
        self.storage = storage
        self.notifier_factory = notifier_factory
        self.sub_notifier_factory = sub_notifier_factory
        self.tenants: dict[str, Tenant] = {}
        self._init_lock = asyncio.Lock()
        self.download_gate = asyncio.Semaphore(config.MAX_CONCURRENT_DOWNLOADS)
        self.metadata_gate = asyncio.Semaphore(4)
        self._sweep_task = None

    async def by_uid(self, uid):
        return await self._by_owner(self.storage.owner_id(uid))

    async def _by_owner(self, owner):
        async with self._init_lock:
            if owner in self.tenants:
                return self.tenants[owner]
            _, data, state = self.storage.for_owner(owner)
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
            queue = DownloadQueue(cfg, self.notifier_factory(owner), tenant_global_semaphore=self.download_gate, tenant_job_limit=64, tenant_usage_audit=audit)
            subscriptions = SubscriptionManager(cfg, queue, self.sub_notifier_factory(owner), metadata_gate=self.metadata_gate, max_subscriptions=8)
            tenant = Tenant(owner, cfg, queue, subscriptions, audit)
            await audit.reconcile(info for q in (queue.queue, queue.pending, queue.done) for _, info in q.saved_items())
            self.tenants[owner] = tenant
            await queue.initialize()
            subscriptions.start_background_loop()
            return tenant

    async def startup(self):
        for owner in self.storage.owners.values():
            await self._by_owner(owner)
        await self.sweep()
        self._sweep_task = asyncio.create_task(self._periodic_sweep())

    async def sweep(self):
        for tenant in tuple(self.tenants.values()):
            try:
                await tenant.sweep()
            except (OSError, ValueError):
                log.warning('Tenant cleanup temporarily unavailable')

    async def _periodic_sweep(self):
        while True:
            await asyncio.sleep(60)
            await self.sweep()

    async def shutdown(self):
        if self._sweep_task:
            self._sweep_task.cancel()
            await asyncio.gather(self._sweep_task, return_exceptions=True)
        for tenant in self.tenants.values():
            if tenant.subscriptions._loop_task:
                tenant.subscriptions._loop_task.cancel()
            if tenant.queue._live_monitor_task:
                tenant.queue._live_monitor_task.cancel()
            tenant.queue.close()
        self.storage.close()
