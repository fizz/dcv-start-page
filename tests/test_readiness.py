import json
import socket

import pytest
from conftest import INSTANCE_ID, TAG_KEY, TAG_VALUE
from fakes import FakeClock, FakeEC2, FakeMeshRunner, FakeRoute53, client_error, make_instance

from dcv_start_page.dns_publish import DnsPublisher
from dcv_start_page.ec2 import Desktop, InstanceResolver, InstanceView, StatusChecks
from dcv_start_page.events import EventLog, Throttle
from dcv_start_page.readiness import (
    MESSAGE_CHECKS_NOT_STARTED,
    MESSAGE_CHECKS_UNREADABLE,
    MESSAGE_DCV_PENDING,
    MESSAGE_IMPAIRED,
    ReadinessChecker,
    status_check_readiness,
    tls_probe,
)
from dcv_start_page.tailnet import MeshClient

RUNNING = InstanceView(INSTANCE_ID, "running", "", "")
HOST = "desktop.example.com"


@pytest.mark.parametrize(
    ("system", "instance", "ready", "message"),
    [
        ("ok", "ok", True, None),
        ("ok", "initializing", False, "AWS has passed 1 of 2 status checks"),
        ("initializing", "ok", False, "AWS has passed 1 of 2 status checks"),
        ("initializing", "initializing", False, "AWS has passed 0 of 2 status checks"),
        ("insufficient-data", "ok", False, "AWS has passed 1 of 2 status checks"),
        ("impaired", "ok", False, MESSAGE_IMPAIRED),
        ("ok", "impaired", False, MESSAGE_IMPAIRED),
        ("impaired", "initializing", False, MESSAGE_IMPAIRED),
    ],
)
def test_status_check_combinations(system, instance, ready, message):
    result = status_check_readiness(StatusChecks(system, instance))
    assert result.ready is ready
    if message:
        assert message in result.message


def test_checks_not_started():
    result = status_check_readiness(None)
    assert not result.ready
    assert result.message == MESSAGE_CHECKS_NOT_STARTED


def checker_for(tmp_path, checks=("ok", "ok"), dns=None, dcv_probe=None, state="running"):
    events = EventLog(str(tmp_path / "events.jsonl"))
    ec2 = FakeEC2([make_instance(INSTANCE_ID, state, {TAG_KEY: TAG_VALUE})])
    if checks:
        ec2.statuses[INSTANCE_ID] = checks
    resolver = InstanceResolver(ec2, events, tag_key=TAG_KEY, tag_value=TAG_VALUE)
    checker = ReadinessChecker(Desktop(ec2, resolver), events, Throttle(60.0), dns=dns,
                               dcv_probe=dcv_probe)
    return checker, ec2, events


def test_not_running_is_never_ready(tmp_path):
    checker, ec2, _ = checker_for(tmp_path)
    for state in ("pending", "stopping", "stopped", "unknown"):
        assert not checker.evaluate(InstanceView(INSTANCE_ID, state, "", ""), HOST).ready
    assert ec2.status_calls == []


def test_unreadable_checks_are_not_ready_and_logged_once_a_minute(tmp_path):
    checker, ec2, events = checker_for(tmp_path)
    ec2.status_error = client_error("RequestLimitExceeded", "slow down")
    first = checker.evaluate(RUNNING, HOST)
    second = checker.evaluate(RUNNING, HOST)
    assert not first.ready and not second.ready
    assert first.message == MESSAGE_CHECKS_UNREADABLE
    lines = [json.loads(line) for line in open(events.path)]
    assert [line["event"] for line in lines] == ["status_checks_unreadable"]


def test_dcv_reachability_gates_readiness(tmp_path):
    reachable = {"value": False}
    checker, _, _ = checker_for(tmp_path, dcv_probe=lambda host: reachable["value"])
    result = checker.evaluate(RUNNING, HOST)
    assert not result.ready and result.message == MESSAGE_DCV_PENDING
    reachable["value"] = True
    assert checker.evaluate(RUNNING, HOST).ready


def test_dcv_probe_exception_fails_closed(tmp_path):
    def broken(host):
        raise RuntimeError("boom")

    checker, _, _ = checker_for(tmp_path, dcv_probe=broken)
    assert not checker.evaluate(RUNNING, HOST).ready


def test_dcv_probe_not_called_until_checks_pass(tmp_path):
    calls = []
    checker, _, _ = checker_for(tmp_path, checks=("ok", "initializing"),
                                dcv_probe=lambda host: calls.append(host) or True)
    assert not checker.evaluate(RUNNING, HOST).ready
    assert calls == []


def test_tls_probe_false_on_closed_port():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    assert tls_probe("127.0.0.1", port, 1.0) is False


def test_tls_probe_false_on_plain_tcp_that_never_speaks_tls():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        assert tls_probe("127.0.0.1", port, 0.5) is False
    finally:
        listener.close()


# ----- DNS publishing -------------------------------------------------------------------

def dns_publisher(tmp_path, peers):
    runner = FakeMeshRunner()
    runner.peers = peers
    route53 = FakeRoute53()
    clock = FakeClock()
    events = EventLog(str(tmp_path / "dns-events.jsonl"), clock=clock)
    publisher = DnsPublisher(route53, MeshClient("tailscale", runner=runner), events,
                             zone_id="/hostedzone/Z0123456789EXAMPLE",
                             record_name="desktop.example.com", node_name="desktop",
                             ttl=30, settle_seconds=300, clock=clock)
    return publisher, route53, runner, clock, events


PEER = {"DNSName": "desktop.tailnet.example.com.", "HostName": "desktop", "Online": True,
        "TailscaleIPs": ["100.64.0.30", "fd7a:115c:a1e0::30"]}


def event_names(events):
    return [json.loads(line)["event"] for line in open(events.path)]


def test_dns_publish_in_sync_settle_ready_sequence(tmp_path):
    publisher, route53, _, clock, events = dns_publisher(tmp_path, [dict(PEER)])
    status = publisher.check()
    assert not status.ready
    assert len(route53.changes) == 1
    change = route53.changes[0]
    assert change["HostedZoneId"] == "Z0123456789EXAMPLE"
    record = change["ChangeBatch"]["Changes"][0]
    assert record["Action"] == "UPSERT"
    assert record["ResourceRecordSet"] == {
        "Name": "desktop.example.com.", "Type": "A", "TTL": 30,
        "ResourceRecords": [{"Value": "100.64.0.30"}]}
    assert "name servers" in status.message
    route53.status = "INSYNC"
    status = publisher.check()
    assert not status.ready and "expire" in status.message
    clock.advance(299)
    assert not publisher.check().ready
    clock.advance(2)
    assert publisher.check().ready
    assert publisher.check().ready
    assert len(route53.changes) == 1
    assert event_names(events) == ["dns_publish", "dns_in_sync", "dns_ready"]


def test_dns_address_change_republishes_and_resettles(tmp_path):
    publisher, route53, runner, clock, _ = dns_publisher(tmp_path, [dict(PEER)])
    route53.status = "INSYNC"
    publisher.check()
    clock.advance(301)
    assert publisher.check().ready
    runner.peers = [dict(PEER, TailscaleIPs=["100.64.0.31"])]
    assert not publisher.check().ready
    assert len(route53.changes) == 2
    assert route53.changes[1]["ChangeBatch"]["Changes"][0]["ResourceRecordSet"][
        "ResourceRecords"] == [{"Value": "100.64.0.31"}]


def test_dns_errors_fail_closed_and_are_rate_limited(tmp_path):
    publisher, route53, _, clock, events = dns_publisher(tmp_path, [dict(PEER)])
    route53.change_error = client_error("AccessDenied", "nope")
    assert not publisher.check().ready
    assert not publisher.check().ready
    assert event_names(events) == ["dns_not_ready"]
    clock.advance(61)
    assert not publisher.check().ready
    assert event_names(events) == ["dns_not_ready", "dns_not_ready"]


def test_dns_ambiguous_peer_is_not_ready(tmp_path):
    publisher, route53, _, _, _ = dns_publisher(tmp_path, [dict(PEER), dict(PEER)])
    assert not publisher.check().ready
    assert route53.changes == []


def test_readiness_waits_for_dns(tmp_path):
    publisher, route53, _, clock, _ = dns_publisher(tmp_path, [dict(PEER)])
    checker, _, _ = checker_for(tmp_path, dns=publisher)
    assert not checker.evaluate(RUNNING, HOST).ready
    route53.status = "INSYNC"
    assert not checker.evaluate(RUNNING, HOST).ready
    clock.advance(301)
    assert checker.evaluate(RUNNING, HOST).ready


def test_dns_not_consulted_before_status_checks_pass(tmp_path):
    publisher, route53, _, _, _ = dns_publisher(tmp_path, [dict(PEER)])
    checker, _, _ = checker_for(tmp_path, checks=None, dns=publisher)
    assert not checker.evaluate(RUNNING, HOST).ready
    assert route53.changes == []
