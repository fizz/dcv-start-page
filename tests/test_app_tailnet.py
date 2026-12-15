import json

import pytest
from conftest import INSTANCE_ID, TAG_KEY, TAG_VALUE, USER_ADDRESS, build_harness
from fakes import client_error

from dcv_start_page.app import App
from dcv_start_page.ec2 import Desktop, InstanceResolver
from dcv_start_page.events import EventLog, Throttle
from dcv_start_page.readiness import ReadinessChecker

SAME_ORIGIN = {"Host": "100.64.0.10:8443", "Origin": "https://100.64.0.10:8443"}


def body_text(response):
    return response.body.decode("utf-8")


def header(response, name):
    return [value for key, value in response.headers if key.lower() == name.lower()]


def events_of(harness, name=None):
    records = [json.loads(line) for line in harness.event_lines()]
    return [record for record in records if name is None or record["event"] == name]


# ----- state table (section 4.2) --------------------------------------------------------

@pytest.mark.parametrize(
    ("state", "checks", "badge", "action", "poll"),
    [
        ("stopped", None, "Stopped", "Start the desktop", "0"),
        ("pending", None, "Starting", "Starting...", "1"),
        ("stopping", None, "Shutting down", "Shutting down...", "1"),
        ("running", ("ok", "initializing"), "Running", "Preparing the connection...", "1"),
        ("running", ("ok", "ok"), "Running", "Open in the DCV viewer", "0"),
    ],
)
def test_state_rows(tmp_path, state, checks, badge, action, poll):
    harness = build_harness(tmp_path, state=state, ready_checks=checks)
    response = harness.request("GET", "/")
    text = body_text(response)
    assert response.status == 200
    assert f">{badge}</span>" in text
    assert action in text
    assert f'data-poll="{poll}"' in text
    assert header(response, "Cache-Control") == ["no-store"]


def test_start_failed_row_offers_try_again(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.ec2.set_state(INSTANCE_ID, "stopped", "Server.InternalError: Internal error on launch",
                          "Server.InternalError")
    text = body_text(harness.request("GET", "/"))
    assert ">Start failed</span>" in text
    assert "Try again" in text
    assert "could not place the desktop" in text
    assert 'action="/api/start"' in text


def test_unknown_row_when_ec2_cannot_be_read(tmp_path):
    harness = build_harness(tmp_path)
    harness.ec2.describe_error = client_error()
    response = harness.request("GET", "/")
    assert response.status == 500
    text = body_text(response)
    assert ">Unknown</span>" in text
    assert "/api/start" not in text
    assert "UnauthorizedOperation" not in text  # no AWS error text to users
    assert events_of(harness, "state_read_failed")


def test_unknown_row_when_tag_matches_nothing(tmp_path):
    harness = build_harness(tmp_path)
    harness.ec2.instances = []
    response = harness.request("GET", "/")
    assert response.status == 500
    assert "No desktop matches this page" in body_text(response)
    assert "Reload this page" not in body_text(response)
    assert events_of(harness, "state_read_failed")[0]["count"] == 0


def test_running_not_ready_shows_the_readiness_message(tmp_path):
    harness = build_harness(tmp_path, state="running", ready_checks=("ok", "initializing"))
    assert "AWS has passed 1 of 2 status checks" in body_text(harness.request("GET", "/"))


def test_idle_text_is_configurable(tmp_path):
    harness = build_harness(tmp_path, idle_text="45 minutes")
    assert "stops itself after 45 minutes with nobody connected" in body_text(
        harness.request("GET", "/"))


def test_identity_line(tmp_path):
    harness = build_harness(tmp_path)
    assert "You are alice@example.com on alice-laptop." in body_text(harness.request("GET", "/"))
    unknown = body_text(harness.request("GET", "/", peer="100.64.0.99"))
    assert "Your address 100.64.0.99 is not recognised" in unknown
    assert "<button type=\"submit\" disabled>" in unknown


def test_page_escapes_system_and_user_values(tmp_path):
    harness = build_harness(tmp_path, title="<script>alert(1)</script>")
    harness.mesh_runner.add_user(USER_ADDRESS, "<img src=x onerror=alert(1)>", "\"><b>")
    text = body_text(harness.request("GET", "/"))
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text
    assert "<img src=x" not in text
    assert "&quot;&gt;&lt;b&gt;" in text


def test_page_is_mobile_and_scheme_aware(tmp_path):
    text = body_text(build_harness(tmp_path).request("GET", "/"))
    assert 'name="viewport"' in text
    assert "prefers-color-scheme:dark" in text
    assert "prefers-reduced-motion:reduce" in text


def test_pages_carry_a_nonce_csp(tmp_path):
    response = build_harness(tmp_path).request("GET", "/")
    policy = header(response, "Content-Security-Policy")[0]
    assert "script-src 'nonce-" in policy
    nonce = policy.split("'nonce-")[1].split("'")[0]
    assert f'<script nonce="{nonce}">' in body_text(response)


# ----- JSON endpoint ------------------------------------------------------------------------

def test_status_json(tmp_path):
    harness = build_harness(tmp_path, state="running", ready_checks=("ok", "ok"))
    response = harness.request("GET", "/api/status")
    assert response.status == 200
    assert response.content_type == "application/json"
    document = json.loads(response.body)
    one = {"state": "running", "reason": "", "ready": True,
           "message": "The desktop is ready. Connect below."}
    # The 1.0 fields stay at the top level when the page has one desktop.
    assert {key: document[key] for key in one} == one
    assert document["desktops"] == [{"instance_id": INSTANCE_ID, "name": "", **one}]
    assert document["signature"] == f"{INSTANCE_ID}:running:true"


def test_status_json_unknown_is_200(tmp_path):
    harness = build_harness(tmp_path)
    harness.ec2.describe_error = client_error()
    response = harness.request("GET", "/api/status")
    document = json.loads(response.body)
    assert response.status == 200
    assert document["state"] == "unknown" and document["ready"] is False
    assert "denied" not in response.body.decode()


# ----- start action (section 4.6) -----------------------------------------------------------

def test_start_when_stopped(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    response = harness.request("POST", "/api/start", SAME_ORIGIN)
    assert response.status == 303
    assert header(response, "Location") == ["/"]
    assert harness.ec2.start_calls == [{"InstanceIds": [INSTANCE_ID]}]
    record = events_of(harness, "started")[0]
    assert record["identity"] == "alice@example.com"
    assert record["node"] == "alice-laptop"
    assert record["source"] == USER_ADDRESS
    assert record["instance_id"] == INSTANCE_ID
    assert record["ec2_state"] == "pending"
    assert record["ts"].endswith("Z")


@pytest.mark.parametrize("state", ["pending", "running", "stopping"])
def test_start_when_not_stopped_is_no_action(tmp_path, state):
    harness = build_harness(tmp_path, state=state)
    response = harness.request("POST", "/api/start", SAME_ORIGIN)
    assert response.status == 303
    assert harness.ec2.start_calls == []
    record = events_of(harness, "no_action")[0]
    assert record["state_seen"] == state
    assert record["identity"] == "alice@example.com"


def test_double_click_starts_once(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.request("POST", "/api/start", SAME_ORIGIN)
    harness.request("POST", "/api/start", SAME_ORIGIN)
    assert len(harness.ec2.start_calls) == 1
    assert [record["event"] for record in events_of(harness)] == ["started", "no_action"]


def test_start_retry_after_start_failed(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.ec2.set_state(INSTANCE_ID, "stopped", "Server.InternalError", "Server.InternalError")
    assert harness.request("POST", "/api/start", SAME_ORIGIN).status == 303
    assert len(harness.ec2.start_calls) == 1


def test_start_ec2_error(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.ec2.start_error = client_error("InsufficientInstanceCapacity", "x" * 1000)
    response = harness.request("POST", "/api/start", SAME_ORIGIN)
    assert response.status == 500
    assert "AWS refused to start the desktop" in body_text(response)
    assert "InsufficientInstanceCapacity" not in body_text(response)
    record = events_of(harness, "start_failed")[0]
    assert "InsufficientInstanceCapacity" in record["error"]
    assert len(record["error"]) <= 300


def test_start_unidentified_is_403(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    response = harness.request("POST", "/api/start", SAME_ORIGIN, peer="100.64.0.99")
    assert response.status == 403
    assert "nothing was started" in body_text(response)
    assert harness.ec2.start_calls == []
    assert events_of(harness, "refused")[0]["reason"] == "unidentified"


def test_start_mesh_lookup_timeout_is_403(tmp_path):
    import subprocess

    harness = build_harness(tmp_path, state="stopped")
    harness.mesh_runner.fail = subprocess.TimeoutExpired(["tailscale"], 10)
    assert harness.request("POST", "/api/start", SAME_ORIGIN).status == 403
    assert harness.ec2.start_calls == []


@pytest.mark.parametrize("headers", [
    {"Host": "100.64.0.10:8443"},
    {"Host": "100.64.0.10:8443", "Origin": "https://evil.example.com"},
    {"Host": "100.64.0.10:8443", "Origin": "null"},
    {"Host": "100.64.0.10:8443", "Referer": "https://evil.example.com/page"},
])
def test_start_cross_origin_is_refused(tmp_path, headers):
    harness = build_harness(tmp_path, state="stopped")
    assert harness.request("POST", "/api/start", headers).status == 403
    assert harness.ec2.start_calls == []


def test_start_accepts_referer_when_origin_absent(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    headers = {"Host": "100.64.0.10:8443", "Referer": "https://100.64.0.10:8443/"}
    assert harness.request("POST", "/api/start", headers).status == 303


def test_start_with_configured_public_origin(tmp_path):
    harness = build_harness(tmp_path, state="stopped",
                            public_origin="https://desktop-start.example.com")
    assert harness.request("POST", "/api/start", SAME_ORIGIN).status == 403
    headers = {"Origin": "https://desktop-start.example.com"}
    assert harness.request("POST", "/api/start", headers).status == 303


def test_start_when_state_unreadable_is_500_and_starts_nothing(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.ec2.describe_error = client_error()
    assert harness.request("POST", "/api/start", SAME_ORIGIN).status == 500
    assert harness.ec2.start_calls == []


# ----- last start record ---------------------------------------------------------------------

def test_last_start_survives_a_restart(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.request("POST", "/api/start", SAME_ORIGIN)
    harness.clock.advance(125)
    # Simulated restart: fresh objects, same log file.
    events = EventLog(harness.config.event_log, clock=harness.clock)
    resolver = InstanceResolver(harness.ec2, events, tag_key=TAG_KEY, tag_value=TAG_VALUE,
                                clock=harness.clock)
    desktop = Desktop(harness.ec2, resolver)
    app = App(harness.config, desktop, ReadinessChecker(desktop, events, Throttle()), events,
              mesh=harness.app.mesh, clock=harness.clock)
    harness.app = app
    text = body_text(harness.request("GET", "/"))
    assert ">Starting</span>" in text
    assert "Started by alice@example.com (alice-laptop) 2 minutes ago." in text


def test_last_start_shown_only_while_pending(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    harness.request("POST", "/api/start", SAME_ORIGIN)
    harness.ec2.set_state(INSTANCE_ID, "running")
    assert "Started by" not in body_text(harness.request("GET", "/"))


# ----- connection file (section 4.5) ----------------------------------------------------------

def test_connection_file_503_when_not_ready(tmp_path):
    harness = build_harness(tmp_path, state="running", ready_checks=("ok", "initializing"))
    response = harness.request("GET", "/connection-file")
    assert response.status == 503
    assert response.content_type.startswith("text/plain")
    assert "not ready" in body_text(response)
    assert "[connect]" not in body_text(response)


def test_connection_file_when_ready(tmp_path):
    harness = build_harness(tmp_path, state="running")
    response = harness.request("GET", "/connection-file")
    assert response.status == 200
    assert response.content_type == "application/x-dcv"
    assert header(response, "Content-Disposition") == [
        'attachment; filename="desktop.example.com.dcv"']
    assert body_text(response) == (
        "[version]\nformat=1.0\n\n[connect]\nhost=desktop.example.com\nport=8443\n"
        "sessionid=console\nweburlpath=/\n")


def test_connection_file_port_is_explicit_even_at_443(tmp_path):
    harness = build_harness(tmp_path, state="running", dcv_port=443)
    assert "port=443\n" in body_text(harness.request("GET", "/connection-file"))
    text = body_text(harness.request("GET", "/"))
    assert 'href="dcv://desktop.example.com:443/#console"' in text
    assert 'data-fallback="https://desktop.example.com/#console"' in text


def test_ready_page_offers_three_ways_in_order(tmp_path):
    text = body_text(build_harness(tmp_path, state="running").request("GET", "/"))
    native = text.index("dcv://desktop.example.com:8443/#console")
    file_link = text.index('href="/connection-file"')
    browser = text.index('href="https://desktop.example.com:8443/#console"')
    assert native < file_link < browser


def test_dcv_probe_gates_the_connect_offer(tmp_path):
    harness = build_harness(tmp_path, state="running", dcv_probe=lambda host: False)
    text = body_text(harness.request("GET", "/"))
    assert "Preparing the connection" in text
    assert "dcv://" not in text
    assert harness.request("GET", "/connection-file").status == 503


# ----- misc -----------------------------------------------------------------------------------

@pytest.mark.parametrize(("method", "path"), [
    ("GET", "/nope"), ("POST", "/"), ("GET", "/api/start"), ("GET", "/login"),
    ("POST", "/logout"), ("DELETE", "/"),
])
def test_everything_else_is_404(tmp_path, method, path):
    response = build_harness(tmp_path).request(method, path)
    assert response.status == 404
    assert header(response, "Cache-Control") == ["no-store"]


def test_query_string_is_ignored_for_routing(tmp_path):
    assert build_harness(tmp_path).request("GET", "/?x=1").status == 200
