import json

from fakes import FakeClock

from dcv_start_page.events import EventLog, Throttle, parse_utc_iso, utc_iso


def test_write_is_one_json_object_per_line_with_utc_time(tmp_path):
    clock = FakeClock(1_800_000_000)
    log = EventLog(str(tmp_path / "events.jsonl"), clock=clock)
    log.write("listening", address="100.64.0.10", port=443, target="tag:k=v", tls=True)
    record = json.loads((tmp_path / "events.jsonl").read_text())
    assert record["event"] == "listening"
    assert record["ts"] == "2027-01-15T08:00:00Z"
    assert parse_utc_iso(record["ts"]) == 1_800_000_000


def test_unwritable_log_does_not_raise(tmp_path, capsys):
    log = EventLog(str(tmp_path / "missing-dir" / "events.jsonl"))
    log.write("started", identity="x")
    log.write("started", identity="y")
    assert capsys.readouterr().err.count("cannot write event log") == 1


def test_last_event_reads_only_the_tail(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(str(path))
    log.write("started", identity="early")
    for index in range(2000):
        log.write("no_action", identity=f"filler-{index}", state_seen="running")
    assert path.stat().st_size > 20 * 1024
    assert log.last_event("started") is None  # beyond the 20 KB tail
    log.write("started", identity="late")
    log.write("no_action", identity="after")
    assert log.last_event("started")["identity"] == "late"


def test_last_event_skips_corrupt_lines(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(str(path))
    log.write("started", identity="good")
    with open(path, "a") as handle:
        handle.write("{not json\n")
    assert log.last_event("started")["identity"] == "good"


def test_last_event_missing_file(tmp_path):
    assert EventLog(str(tmp_path / "none.jsonl")).last_event("started") is None


def test_throttle():
    clock = FakeClock(0)
    throttle = Throttle(60, clock)
    assert throttle.allow("a")
    assert not throttle.allow("a")
    assert throttle.allow("b")
    clock.advance(60)
    assert throttle.allow("a")


def test_utc_iso_round_trip():
    assert parse_utc_iso(utc_iso(0)) == 0
    assert parse_utc_iso("garbage") is None
