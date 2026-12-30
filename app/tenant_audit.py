"""Bounded local zero-cost usage ledger; no billing API or source identifiers."""
from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path

from state_store import AtomicJsonStore

MAX_EVENTS = 4096
AUDIT_RETENTION = 30 * 86400


class UsageAudit:
    def __init__(self, state_dir, *, clock=time.time):
        self.store = AtomicJsonStore(str(Path(state_dir) / 'usage.json'), kind='tenant_usage_v1', max_bytes=1024 * 1024)
        self.clock = clock
        self.lock = asyncio.Lock()
        data = self.store.load() or {}
        self.events = data.get('events') or {}
        if not isinstance(self.events, dict) or len(self.events) > MAX_EVENTS:
            raise ValueError('Invalid tenant usage ledger')
        for key, event in self.events.items():
            if (not re.fullmatch(r'[0-9a-f]{32}', key) or not isinstance(event, dict)
                    or event.get('price_usd') != 0 or not isinstance(event.get('created'), int)
                    or event.get('state') not in ('prepared', 'accepted', 'completed')
                    or (event.get('state') == 'completed' and not isinstance(event.get('completed_at'), int))):
                raise ValueError('Invalid tenant usage event')

    async def _change(self, info, state):
        job = getattr(info, 'job_id', None)
        if not isinstance(job, str) or not re.fullmatch(r'[0-9a-f]{32}', job) or getattr(info, 'price_usd', None) != 0:
            return
        async with self.lock:
            now = int(self.clock())
            proposed = {k: v for k, v in self.events.items() if v['created'] > now - AUDIT_RETENTION}
            previous = proposed.get(job)
            if state == 'abort':
                if previous and previous['state'] == 'prepared':
                    proposed.pop(job)
            else:
                if previous is None and len(proposed) >= MAX_EVENTS:
                    raise ValueError('Tenant usage ledger capacity reached')
                event = dict(previous or {'price_usd': 0, 'created': int(info.timestamp / 1e9), 'state': 'prepared'})
                if state == 'completed' and event['state'] != 'completed':
                    event['state'] = 'completed'
                    event['completed_at'] = now
                elif state == 'accepted' and event['state'] == 'prepared':
                    event['state'] = 'accepted'
                proposed[job] = event
            if proposed != self.events:
                await asyncio.to_thread(self.store.save, {'events': proposed})
                self.events = proposed

    async def prepare(self, info):
        await self._change(info, 'prepared')

    async def accept(self, info):
        await self._change(info, 'accepted')

    async def abort(self, info):
        await self._change(info, 'abort')

    async def complete(self, info):
        if getattr(info, 'status', None) == 'finished':
            await self._change(info, 'completed')

    async def prune(self):
        async with self.lock:
            cutoff = int(self.clock()) - AUDIT_RETENTION
            proposed = {k: v for k, v in self.events.items() if v["created"] > cutoff}
            if proposed != self.events:
                await asyncio.to_thread(self.store.save, {"events": proposed})
                self.events = proposed

    async def reconcile(self, infos):
        for info in infos:
            if getattr(info, 'status', None) == 'finished':
                await self.complete(info)
            else:
                await self.accept(info)
        await self.prune()
