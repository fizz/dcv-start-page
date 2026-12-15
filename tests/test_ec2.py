import json

import pytest
from conftest import INSTANCE_ID, TAG_KEY, TAG_VALUE
from fakes import FakeClock, FakeEC2, client_error, make_instance

from dcv_start_page.ec2 import Desktop, DesktopError, InstanceResolver, ResolveError
from dcv_start_page.events import EventLog

OTHER_ID = "i-0fedcba9876543210"


def resolver_for(ec2, tmp_path, clock=None, **kwargs):
    events = EventLog(str(tmp_path / "events.jsonl"))
    clock = clock or FakeClock()
    kwargs.setdefault("tag_key", TAG_KEY)
    kwargs.setdefault("tag_value", TAG_VALUE)
    return InstanceResolver(ec2, events, clock=clock, **kwargs), events, clock


def test_one_match_resolves(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE}),
                   make_instance(OTHER_ID, "running", {"Name": "other"})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert resolver.resolve_all() == [INSTANCE_ID]


def test_zero_matches_is_an_error_with_the_count(tmp_path):
    ec2 = FakeEC2([make_instance(OTHER_ID, "running", {"Name": "other"})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    with pytest.raises(ResolveError) as raised:
        resolver.resolve_all()
    assert raised.value.count == 0
    assert "0 matches" in str(raised.value)


def test_several_matches_all_resolve_in_id_order(tmp_path):
    ec2 = FakeEC2([make_instance(OTHER_ID, "running", {TAG_KEY: TAG_VALUE}),
                   make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert resolver.resolve_all() == [INSTANCE_ID, OTHER_ID]


def test_views_carry_name_and_host_tags(tmp_path):
    ec2 = FakeEC2([
        make_instance(INSTANCE_ID, "stopped",
                      {TAG_KEY: TAG_VALUE, "Name": "eval", "DcvHost": "eval.example.com"}),
        make_instance(OTHER_ID, "running", {TAG_KEY: TAG_VALUE}),
    ])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    views = Desktop(ec2, resolver).views()
    assert [(v.instance_id, v.label, v.dcv_host) for v in views] == [
        (INSTANCE_ID, "eval", "eval.example.com"), (OTHER_ID, OTHER_ID, "")]
    assert len(ec2.describe_calls) == 2  # one filtered lookup, one read of both ids


def test_terminated_and_shutting_down_are_excluded(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE}),
                   make_instance(OTHER_ID, "terminated", {TAG_KEY: TAG_VALUE}),
                   make_instance("i-0aaaaaaaaaaaaaaaa", "shutting-down", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert resolver.resolve_all() == [INSTANCE_ID]


def test_filters_are_applied_together_in_one_call(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    resolver.resolve_all()
    assert len(ec2.describe_calls) == 1
    filters = ec2.describe_calls[0]["Filters"]
    names = [item["Name"] for item in filters]
    assert names == [f"tag:{TAG_KEY}", "instance-state-name"]
    assert filters[0]["Values"] == [TAG_VALUE]
    assert set(filters[1]["Values"]) == {"pending", "running", "stopping", "stopped"}


def test_pagination_is_followed(tmp_path):
    ec2 = FakeEC2([make_instance(f"i-0{index:016x}", "running", {"Name": "x"})
                   for index in range(3)]
                  + [make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})],
                  page_size=1)
    ec2.instances.append(make_instance(OTHER_ID, "stopped", {TAG_KEY: TAG_VALUE}))
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert resolver.resolve_all() == sorted([INSTANCE_ID, OTHER_ID])


def test_cache_holds_then_expires(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, _, clock = resolver_for(ec2, tmp_path, cache_seconds=60)
    resolver.resolve_all()
    clock.advance(59)
    resolver.resolve_all()
    assert len(ec2.describe_calls) == 1
    clock.advance(2)
    resolver.resolve_all()
    assert len(ec2.describe_calls) == 2


def test_id_change_writes_an_event(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, events, clock = resolver_for(ec2, tmp_path, cache_seconds=60)
    assert resolver.resolve_all() == [INSTANCE_ID]
    ec2.instances = [make_instance(OTHER_ID, "stopped", {TAG_KEY: TAG_VALUE})]
    clock.advance(61)
    assert resolver.resolve_all() == [OTHER_ID]
    records = [json.loads(line) for line in open(events.path)]
    changed = [record for record in records if record["event"] == "instances_changed"]
    assert changed == [{"ts": changed[0]["ts"], "event": "instances_changed",
                        "old_ids": [INSTANCE_ID], "new_ids": [OTHER_ID]}]


def test_fixed_id_fallback_needs_no_lookup(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped")])
    resolver, _, _ = resolver_for(ec2, tmp_path, tag_key=None, tag_value=None,
                                  instance_id=INSTANCE_ID)
    assert resolver.resolve_all() == [INSTANCE_ID]
    assert ec2.describe_calls == []


def test_resolver_requires_a_target(tmp_path):
    with pytest.raises(ValueError):
        resolver_for(FakeEC2(), tmp_path, tag_key=None, tag_value=None)


@pytest.mark.parametrize(
    ("reason", "code", "expected"),
    [
        ("Server.InternalError: Internal error on launch", "Server.InternalError", True),
        ("", "Server.InsufficientInstanceCapacity", True),
        ("Server.InternalError: Internal error on launch", "", True),
        ("User initiated (2026-01-01 00:00:00 GMT)", "Client.UserInitiatedShutdown", False),
        ("", "", False),
    ],
)
def test_start_failed_detection(tmp_path, reason, code, expected):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE}, reason, code)])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    view = Desktop(ec2, resolver).views()[0]
    assert view.start_failed is expected


def test_start_failed_only_applies_to_stopped(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "running", {TAG_KEY: TAG_VALUE},
                                 "Server.InternalError", "Server.InternalError")])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert Desktop(ec2, resolver).views()[0].start_failed is False


def test_describe_failure_raises_desktop_error(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    desktop = Desktop(ec2, resolver)
    resolver.resolve_all()
    ec2.describe_error = client_error()
    with pytest.raises(DesktopError):
        desktop.views()


def test_status_checks_absent_and_present(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "running", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    desktop = Desktop(ec2, resolver)
    assert desktop.status_checks(INSTANCE_ID) is None
    ec2.statuses[INSTANCE_ID] = ("ok", "initializing")
    checks = desktop.status_checks(INSTANCE_ID)
    assert (checks.system, checks.instance) == ("ok", "initializing")
    assert ec2.status_calls[-1]["IncludeAllInstances"] is True


def test_start_returns_the_reported_state(tmp_path):
    ec2 = FakeEC2([make_instance(INSTANCE_ID, "stopped", {TAG_KEY: TAG_VALUE})])
    resolver, _, _ = resolver_for(ec2, tmp_path)
    assert Desktop(ec2, resolver).start(INSTANCE_ID) == "pending"
    assert ec2.start_calls == [{"InstanceIds": [INSTANCE_ID]}]
