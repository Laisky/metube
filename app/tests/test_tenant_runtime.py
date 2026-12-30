"""Runtime capacity is operational, never a fixed registered-user count."""
from types import SimpleNamespace
from tenant_runtime import TenantRuntime

def context(statuses=(), *, leases=0, probe=False, adds=0, checks=()):
    queue = SimpleNamespace(_adds_in_flight=adds, _scheduled_probe_active=probe,
        queue={str(i):SimpleNamespace(info=SimpleNamespace(status=s)) for i,s in enumerate(statuses)})
    subscriptions=SimpleNamespace(_checks_in_flight=set(checks), _pending_urls=set())
    return SimpleNamespace(queue=queue, subscriptions=subscriptions, leases=leases, restoring=())

def test_scheduled_cold_tenant_is_evictable_but_inflight_or_queued_work_never_is():
    assert TenantRuntime._idle(context())
    assert TenantRuntime._idle(context(["scheduled", "scheduled"]))
    assert not TenantRuntime._idle(context(["scheduled"], probe=True))
    assert not TenantRuntime._idle(context(["scheduled","queued"]))
    assert not TenantRuntime._idle(context(["downloading"]))
    assert not TenantRuntime._idle(context(leases=1))
    assert not TenantRuntime._idle(context(adds=1))
    assert not TenantRuntime._idle(context(checks=["feed"]))
