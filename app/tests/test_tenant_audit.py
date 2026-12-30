import json
from types import SimpleNamespace
import pytest
from tenant_audit import UsageAudit


@pytest.mark.asyncio
async def test_zero_audit_is_durable_idempotent_and_no_private_source(tmp_path):
    audit = UsageAudit(tmp_path, clock=lambda: 100)
    a = SimpleNamespace(job_id='a'*32, price_usd=0, timestamp=99e9, status='pending', url='private-fixture-url', title='private-fixture-title')
    await audit.prepare(a)
    await audit.accept(a)
    await audit.accept(a)
    await audit.complete(a)
    assert audit.events[a.job_id]['state']=='accepted'
    a.status='finished'
    await audit.complete(a)
    await audit.complete(a)
    failed = SimpleNamespace(job_id='b'*32, price_usd=0, timestamp=99e9, status='error')
    await audit.prepare(failed)
    await audit.accept(failed)
    await audit.complete(failed)
    rejected = SimpleNamespace(job_id='c'*32, price_usd=0, timestamp=99e9, status='error')
    await audit.prepare(rejected)
    await audit.abort(rejected)
    restarted=UsageAudit(tmp_path, clock=lambda: 100)
    await restarted.reconcile([a,failed])
    assert sum(e['state']=='completed' for e in restarted.events.values())==1
    assert len(restarted.events)==2
    text=(tmp_path/'usage.json').read_text()
    assert 'private-fixture' not in text
    assert all(e['price_usd']==0 for e in json.loads(text)['events'].values())
