"""Several desktops behind one tag: one row each, each with its own start and connect."""

import json

from conftest import INSTANCE_ID, TAG_KEY, TAG_VALUE, build_harness
from fakes import make_instance

OTHER_ID = "i-0fedcba9876543210"
STRANGER_ID = "i-0aaaaaaaaaaaaaaaa"
SAME_ORIGIN = {"Host": "100.64.0.10:8443", "Origin": "https://100.64.0.10:8443"}


def body_text(response):
    return response.body.decode("utf-8")


def events_of(harness, name):
    records = [json.loads(line) for line in harness.event_lines()]
    return [record for record in records if record["event"] == name]


def two_desktops(tmp_path, first="stopped", second="stopped", second_host="gpu.example.com",
                 **kwargs):
    harness = build_harness(tmp_path, state=first, **kwargs)
    harness.ec2.instances[0]["Tags"] += [{"Key": "Name", "Value": "eval"},
                                         {"Key": "DcvHost", "Value": "eval.example.com"}]
    tags = {TAG_KEY: TAG_VALUE, "Name": "gpu"}
    if second_host:
        tags["DcvHost"] = second_host
    harness.ec2.instances.append(make_instance(OTHER_ID, second, tags))
    harness.ec2.statuses[OTHER_ID] = ("ok", "ok")
    # A stopped instance outside the tag: the page must never start it.
    harness.ec2.instances.append(make_instance(STRANGER_ID, "stopped", {"Name": "other"}))
    return harness


def start(harness, instance_id=None):
    body = f"instance_id={instance_id}".encode() if instance_id else b""
    return harness.request("POST", "/api/start", SAME_ORIGIN, body=body)


# ----- page ------------------------------------------------------------------------------

def test_two_desktops_render_two_rows(tmp_path):
    harness = two_desktops(tmp_path, first="stopped", second="running")
    response = harness.request("GET", "/")
    text = body_text(response)
    assert response.status == 200
    assert text.count('<section class="desktop">') == 2
    assert "<h2>eval</h2>" in text and "<h2>gpu</h2>" in text
    assert text.index("<h2>eval</h2>") < text.index("<h2>gpu</h2>")
    assert f'name="instance_id" value="{INSTANCE_ID}"' in text
    assert 'href="dcv://gpu.example.com:8443/#console"' in text
    assert f'href="/connection-file?instance_id={OTHER_ID}"' in text
    assert "2 desktops." in text
    assert STRANGER_ID not in text


def test_each_row_uses_its_own_host_tag_not_the_configured_host(tmp_path):
    text = body_text(two_desktops(tmp_path, first="running", second="running")
                     .request("GET", "/"))
    assert "dcv://eval.example.com:8443/" in text
    assert "dcv://gpu.example.com:8443/" in text
    assert "desktop.example.com" not in text


def test_row_without_a_host_tag_offers_no_connection(tmp_path):
    harness = two_desktops(tmp_path, first="running", second="running", second_host="")
    text = body_text(harness.request("GET", "/"))
    gpu_row = text[text.index("<h2>gpu</h2>"):]
    assert "does not know its address" in gpu_row
    assert "dcv://" not in gpu_row
    assert 'data-poll="0"' in text


def test_single_desktop_without_host_tag_falls_back_to_configured_host(tmp_path):
    text = body_text(build_harness(tmp_path, state="running").request("GET", "/"))
    assert '<section class="desktop">' not in text
    assert 'href="dcv://desktop.example.com:8443/#console"' in text


def test_probe_is_asked_about_each_desktops_own_host(tmp_path):
    asked = []
    harness = two_desktops(tmp_path, first="running", second="running",
                           dcv_probe=lambda host: asked.append(host) or True)
    harness.request("GET", "/")
    assert sorted(asked) == ["eval.example.com", "gpu.example.com"]


def test_page_polls_when_any_row_is_changing(tmp_path):
    text = body_text(two_desktops(tmp_path, first="stopped", second="pending")
                     .request("GET", "/"))
    assert 'data-poll="1"' in text
    assert f'data-signature="{INSTANCE_ID}:stopped:false;{OTHER_ID}:pending:false"' in text


# ----- start -----------------------------------------------------------------------------

def test_start_names_the_desktop(tmp_path):
    harness = two_desktops(tmp_path)
    response = start(harness, OTHER_ID)
    assert response.status == 303
    assert harness.ec2.start_calls == [{"InstanceIds": [OTHER_ID]}]
    assert events_of(harness, "started")[0]["instance_id"] == OTHER_ID


def test_start_refuses_an_id_outside_the_tagged_set(tmp_path):
    harness = two_desktops(tmp_path)
    response = start(harness, STRANGER_ID)
    assert response.status == 403
    assert "does not look after that desktop" in body_text(response)
    assert harness.ec2.start_calls == []
    record = events_of(harness, "refused")[0]
    assert record["reason"] == "not_a_target" and record["requested"] == STRANGER_ID


def test_start_without_an_id_is_refused_when_there_are_several(tmp_path):
    harness = two_desktops(tmp_path)
    assert start(harness).status == 403
    assert harness.ec2.start_calls == []


def test_start_without_an_id_still_works_with_one_desktop(tmp_path):
    harness = build_harness(tmp_path, state="stopped")
    assert start(harness).status == 303
    assert harness.ec2.start_calls == [{"InstanceIds": [INSTANCE_ID]}]


def test_start_refuses_a_malformed_id(tmp_path):
    harness = two_desktops(tmp_path)
    response = start(harness, "i-<script>")
    assert response.status == 400
    assert harness.ec2.start_calls == []
    assert events_of(harness, "refused")[0]["reason"] == "bad_instance_id"


def test_last_start_text_belongs_to_its_own_row(tmp_path):
    harness = two_desktops(tmp_path)
    start(harness, OTHER_ID)
    harness.ec2.set_state(INSTANCE_ID, "pending")
    text = body_text(harness.request("GET", "/"))
    eval_row = text[text.index("<h2>eval</h2>"):text.index("<h2>gpu</h2>")]
    gpu_row = text[text.index("<h2>gpu</h2>"):]
    assert "Started by" not in eval_row
    assert "Started by alice@example.com" in gpu_row


# ----- status JSON and connection file ---------------------------------------------------

def test_status_json_lists_every_desktop(tmp_path):
    document = json.loads(two_desktops(tmp_path, second="running")
                          .request("GET", "/api/status").body)
    assert [d["instance_id"] for d in document["desktops"]] == [INSTANCE_ID, OTHER_ID]
    assert [d["name"] for d in document["desktops"]] == ["eval", "gpu"]
    assert "state" not in document  # no single desktop to describe at the top level


def test_status_json_for_one_named_desktop(tmp_path):
    harness = two_desktops(tmp_path, second="running")
    document = json.loads(harness.request("GET", f"/api/status?instance_id={OTHER_ID}").body)
    assert document["state"] == "running" and document["ready"] is True


def test_connection_file_for_a_named_desktop(tmp_path):
    harness = two_desktops(tmp_path, first="running", second="running")
    response = harness.request("GET", f"/connection-file?instance_id={OTHER_ID}")
    assert response.status == 200
    assert "host=gpu.example.com\n" in body_text(response)


def test_connection_file_needs_an_id_when_there_are_several(tmp_path):
    harness = two_desktops(tmp_path, first="running", second="running")
    assert harness.request("GET", "/connection-file").status == 503
    assert harness.request("GET", f"/connection-file?instance_id={STRANGER_ID}").status == 503
