import datetime
import json
from urllib.parse import urlencode, urlsplit

import pytest
from conftest import PUBLIC_ORIGIN, build_harness
from saml_idp import IDP_SSO_URL, FakeIdp, request_id_from, xmlsec_binary

from dcv_start_page.auth import COOKIE_NAME
from dcv_start_page.saml import (
    REQUEST_COOKIE_NAME,
    PendingRequests,
    ReplayCache,
    SamlError,
    SamlProvider,
    SamlSessionCodec,
    parse_allowed_users,
    read_idp_metadata,
)

pytestmark = pytest.mark.skipif(xmlsec_binary() is None, reason="xmlsec1 is not installed")

ORIGIN = {"Origin": PUBLIC_ORIGIN}
PEER = "203.0.113.10"
ENTITY_ID = f"{PUBLIC_ORIGIN}/saml/metadata"
ACS_URL = f"{PUBLIC_ORIGIN}/saml/acs"


def header(response, name):
    return [value for key, value in response.headers if key.lower() == name.lower()]


def cookie_value(response, name):
    for set_cookie in header(response, "Set-Cookie"):
        key, _, rest = set_cookie.partition("=")
        if key == name:
            return rest.split(";", 1)[0]
    return None


def events(harness):
    return [json.loads(line) for line in harness.event_lines()]


@pytest.fixture
def harness(tmp_path):
    return build_harness(tmp_path, mode="saml")


def begin(harness):
    """GET /login. Returns the request id and the request cookie the browser now holds."""
    response = harness.request("GET", "/login", peer=PEER)
    assert response.status == 303
    request_id = request_id_from(header(response, "Location")[0])
    assert cookie_value(response, REQUEST_COOKIE_NAME) == request_id
    return request_id


def post_acs(harness, saml_response, request_cookie):
    headers = {"Origin": "https://portal.sso.us-east-1.amazonaws.com"}
    if request_cookie:
        headers["Cookie"] = f"{REQUEST_COOKIE_NAME}={request_cookie}"
    body = urlencode({"SAMLResponse": saml_response}).encode()
    return harness.request("POST", "/saml/acs", headers, body, peer=PEER)


def sign_in(harness, **overrides):
    request_id = begin(harness)
    arguments = dict(in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID)
    arguments.update(overrides)
    return post_acs(harness, harness.idp.response(**arguments), request_id)


def with_session(value, extra=None):
    headers = {"Cookie": f"{COOKIE_NAME}={value}"}
    headers.update(extra or {})
    return headers


# ----- redirect and metadata --------------------------------------------------------------


def test_login_redirects_to_the_idp_with_an_authn_request(harness):
    response = harness.request("GET", "/login")
    assert response.status == 303
    location = header(response, "Location")[0]
    parts = urlsplit(location)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == IDP_SSO_URL
    assert "SAMLRequest=" in parts.query
    request_cookie = [
        value for value in header(response, "Set-Cookie") if value.startswith(REQUEST_COOKIE_NAME)
    ][0]
    for flag in ("Secure", "HttpOnly", "SameSite=None", "Path=/", "Max-Age=600"):
        assert flag in request_cookie
    # The request names this page's ACS URL and entity id.
    import base64
    import zlib
    from urllib.parse import parse_qs

    raw = zlib.decompress(base64.b64decode(parse_qs(parts.query)["SAMLRequest"][0]), -15)
    text = raw.decode()
    assert f'AssertionConsumerServiceURL="{ACS_URL}"' in text
    assert ENTITY_ID in text


def test_without_session_everything_goes_to_sign_in(harness):
    response = harness.request("GET", "/")
    assert response.status == 303 and header(response, "Location") == ["/login"]
    assert harness.request("GET", "/api/status").status == 401
    assert harness.request("GET", "/connection-file").status == 303
    response = harness.request("POST", "/api/start", dict(ORIGIN))
    assert response.status == 303 and header(response, "Location") == ["/login"]
    assert harness.ec2.start_calls == []


def test_sp_metadata(harness):
    response = harness.request("GET", "/saml/metadata")
    assert response.status == 200
    assert response.content_type == "application/samlmetadata+xml"
    text = response.body.decode()
    assert f'entityID="{ENTITY_ID}"' in text
    assert f'Location="{ACS_URL}"' in text
    assert "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" in text


def test_password_routes_do_not_exist_in_saml_mode(harness):
    assert harness.request("POST", "/login", dict(ORIGIN), b"password=x").status == 404


# ----- the ACS --------------------------------------------------------------------------


def test_valid_signed_response_sets_the_session(harness):
    response = sign_in(harness)
    assert response.status == 200
    assert '<meta http-equiv="refresh" content="0;url=/">' in response.body.decode()
    session_cookie = [
        value for value in header(response, "Set-Cookie") if value.startswith(f"{COOKIE_NAME}=")
    ][0]
    for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/", f"Max-Age={12 * 3600}"):
        assert flag in session_cookie
    assert any(
        value.startswith(f"{REQUEST_COOKIE_NAME}=;") and "Max-Age=0" in value
        for value in header(response, "Set-Cookie")
    )
    record = events(harness)[-1]
    assert record["event"] == "signin_succeeded"
    assert record["user"] == "rod@example.com"
    assert record["display_name"] == "Rod Peace"
    assert record["source"] == PEER

    session = cookie_value(response, COOKIE_NAME)
    page = harness.request("GET", "/", with_session(session))
    assert page.status == 200
    text = page.body.decode()
    assert "Signed in as Rod Peace (rod@example.com)" in text
    assert 'action="/logout"' in text
    assert harness.request("GET", "/api/status", with_session(session)).status == 200
    assert harness.request("GET", "/login", with_session(session)).status == 303


def test_start_records_the_saml_user(harness):
    session = cookie_value(sign_in(harness), COOKIE_NAME)
    response = harness.request("POST", "/api/start", with_session(session, ORIGIN), peer=PEER)
    assert response.status == 303
    record = [entry for entry in events(harness) if entry["event"] == "started"][0]
    assert record["identity"] == "saml user rod@example.com"
    assert record["display_name"] == "Rod Peace"
    assert record["node"] == "rod@example.com"
    assert record["source"] == PEER
    harness.ec2.set_state("i-0123456789abcdef0", "pending")
    text = harness.request("GET", "/", with_session(session)).body.decode()
    assert "Started by Rod Peace (rod@example.com)" in text


def test_name_falls_back_to_email_then_nothing(harness):
    response = sign_in(harness, user="rod", attributes={"email": "rod@example.com"})
    assert response.status == 200
    assert events(harness)[-1]["display_name"] == "rod@example.com"
    session = cookie_value(response, COOKIE_NAME)
    harness.request("POST", "/api/start", with_session(session, ORIGIN))
    record = [entry for entry in events(harness) if entry["event"] == "started"][0]
    assert record["identity"] == "saml user rod"


def refused(harness, response, reason):
    assert response.status == 403, response.body
    assert cookie_value(response, COOKIE_NAME) is None
    record = events(harness)[-1]
    assert record["event"] == "signin_failed"
    assert record["reason"] == reason, record
    assert record["source"] == PEER


def test_wrong_audience_is_refused(harness):
    refused(
        harness,
        sign_in(harness, audience="https://other.example.com/saml/metadata"),
        "invalid_response",
    )


def test_expired_assertion_is_refused(harness):
    past = datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=30)
    refused(harness, sign_in(harness, issued=past, lifetime_minutes=5), "invalid_response")


def test_assertion_from_the_future_is_refused(harness):
    future = datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=30)
    refused(harness, sign_in(harness, issued=future), "invalid_response")


def test_small_clock_skew_is_accepted(harness):
    # NotBefore is 1 minute before issue; issued 30 seconds ahead stays inside the skew.
    ahead = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=90)
    assert sign_in(harness, issued=ahead).status == 200


def test_unsigned_response_is_refused(harness):
    refused(harness, sign_in(harness, sign=False), "invalid_response")


def test_response_signed_by_another_key_is_refused(harness, tmp_path):
    stranger = FakeIdp.create(tmp_path / "stranger")
    request_id = begin(harness)
    forged = stranger.response(in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID)
    refused(harness, post_acs(harness, forged, request_id), "invalid_response")


def test_tampered_signed_response_is_refused(harness):
    import base64

    request_id = begin(harness)
    good = harness.idp.response(in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID)
    text = base64.b64decode(good).decode().replace("rod@example.com", "eve@example.com")
    tampered = base64.b64encode(text.encode()).decode()
    refused(harness, post_acs(harness, tampered, request_id), "invalid_response")


def test_wrong_in_response_to_is_refused(harness):
    request_id = begin(harness)
    other = begin(harness)  # a second, real, pending request
    response = harness.idp.response(in_response_to=other, acs_url=ACS_URL, audience=ENTITY_ID)
    refused(harness, post_acs(harness, response, request_id), "invalid_response")


def test_unsolicited_response_is_refused(harness):
    response = harness.idp.response(
        in_response_to="_never_sent", acs_url=ACS_URL, audience=ENTITY_ID
    )
    refused(harness, post_acs(harness, response, "_never_sent"), "unknown_request")


def test_response_without_the_request_cookie_is_refused(harness):
    request_id = begin(harness)
    response = harness.idp.response(in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID)
    refused(harness, post_acs(harness, response, None), "no_request")


def test_replay_is_refused(harness):
    request_id = begin(harness)
    response = harness.idp.response(in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID)
    assert post_acs(harness, response, request_id).status == 200
    refused(harness, post_acs(harness, response, request_id), "unknown_request")


def test_replay_of_an_assertion_under_a_new_request_is_refused(harness):
    first = begin(harness)
    assert (
        post_acs(
            harness,
            harness.idp.response(
                in_response_to=first,
                acs_url=ACS_URL,
                audience=ENTITY_ID,
                assertion_id="_fixed_assertion",
            ),
            first,
        ).status
        == 200
    )
    second = begin(harness)
    refused(
        harness,
        post_acs(
            harness,
            harness.idp.response(
                in_response_to=second,
                acs_url=ACS_URL,
                audience=ENTITY_ID,
                assertion_id="_fixed_assertion",
            ),
            second,
        ),
        "replay",
    )


def test_wrong_destination_is_refused(harness):
    refused(
        harness,
        sign_in(harness, destination="https://other.example.com/saml/acs"),
        "invalid_response",
    )


def test_wrong_recipient_is_refused(harness):
    response = sign_in(harness, recipient="https://other.example.com/saml/acs")
    assert response.status == 403
    assert events(harness)[-1]["reason"] == "wrong_recipient"


def test_garbage_is_refused(harness):
    request_id = begin(harness)
    refused(harness, post_acs(harness, "bm90IHhtbA==", request_id), "invalid_response")
    refused(harness, post_acs(harness, "", "x"), "no_response")


def test_session_not_on_or_after_shortens_the_session(harness):
    end = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)
    response = sign_in(harness, session_not_on_or_after=end)
    assert response.status == 200
    session_cookie = [
        value for value in header(response, "Set-Cookie") if value.startswith(f"{COOKIE_NAME}=")
    ][0]
    max_age = int(session_cookie.split("Max-Age=", 1)[1].split(";", 1)[0])
    assert 3500 <= max_age <= 3600
    session = cookie_value(response, COOKIE_NAME)
    harness.clock.advance(3601)
    assert harness.request("GET", "/", with_session(session)).status == 303


def test_no_saml_response_or_cookie_value_in_the_log(harness):
    request_id = begin(harness)
    saml_response = harness.idp.response(
        in_response_to=request_id, acs_url=ACS_URL, audience=ENTITY_ID
    )
    response = post_acs(harness, saml_response, request_id)
    session = cookie_value(response, COOKIE_NAME)
    harness.request("POST", "/api/start", with_session(session, ORIGIN))
    log_text = "\n".join(harness.event_lines())
    assert saml_response[:40] not in log_text
    assert session not in log_text and session.rsplit(".", 1)[1] not in log_text


def test_large_response_body_is_within_the_limit(harness):
    assert harness.app.body_limit("/saml/acs") > 64 * 1024
    assert harness.app.body_limit("/login") == 8192


# ----- allowlist and logout -------------------------------------------------------------


def test_allowlist_admits_listed_users(tmp_path):
    harness = build_harness(
        tmp_path, mode="saml", saml_allowed_users="ROD@example.com, other@example.com"
    )
    assert sign_in(harness).status == 200


def test_allowlist_matches_the_email_attribute(tmp_path):
    harness = build_harness(tmp_path, mode="saml", saml_allowed_users="rod@example.com")
    response = sign_in(
        harness, user="0123-subject-id", attributes={"email": "rod@example.com", "name": "Rod"}
    )
    assert response.status == 200


def test_allowlist_refuses_others(tmp_path):
    harness = build_harness(tmp_path, mode="saml", saml_allowed_users="someone@example.com")
    response = sign_in(harness)
    assert response.status == 403
    assert cookie_value(response, COOKIE_NAME) is None
    record = events(harness)[-1]
    assert record["event"] == "refused" and record["reason"] == "not_allowed"
    assert record["user"] == "rod@example.com"


def test_logout_clears_the_cookie_and_does_not_sign_in_again(harness):
    session = cookie_value(sign_in(harness), COOKIE_NAME)
    response = harness.request("POST", "/logout", with_session(session, ORIGIN))
    assert response.status == 200
    assert "Max-Age=0" in header(response, "Set-Cookie")[0]
    assert "signed out" in response.body.decode()


def test_logout_needs_the_origin(harness):
    session = cookie_value(sign_in(harness), COOKIE_NAME)
    evil = {"Origin": "https://evil.example.com"}
    assert harness.request("POST", "/logout", with_session(session, evil)).status == 403
    assert harness.request("POST", "/api/start", with_session(session, evil)).status == 403
    assert harness.ec2.start_calls == []


def test_password_cookie_is_not_a_saml_session(tmp_path):
    from conftest import PASSWORD

    password = build_harness(tmp_path / "p", mode="password")
    login = password.request(
        "POST", "/login", dict(ORIGIN), urlencode({"password": PASSWORD}).encode()
    )
    value = cookie_value(login, COOKIE_NAME)
    saml = build_harness(tmp_path / "s", mode="saml")
    assert saml.request("GET", "/", with_session(value)).status == 303


# ----- units ----------------------------------------------------------------------------


def test_session_codec_rejects_tampering_and_other_bindings():
    codec = SamlSessionCodec(lambda: b"k" * 32, "binding-a", 3600, clock=lambda: 1000.0)
    value, session = codec.issue("rod", "Rod")
    assert codec.verify(value) == session
    assert session.identity == "saml user rod"
    payload, signature = value.rsplit(".", 1)
    parts = payload.split(".")
    parts[4] = "ZXZl"  # "eve"
    assert codec.verify(".".join(parts) + "." + signature) is None
    other = SamlSessionCodec(lambda: b"k" * 32, "binding-b", 3600, clock=lambda: 1000.0)
    assert other.verify(value) is None
    later = SamlSessionCodec(lambda: b"k" * 32, "binding-a", 3600, clock=lambda: 4600.0)
    assert later.verify(value) is None
    for junk in ("", "garbage", "a.b.c.d.e.f.g"):
        assert codec.verify(junk) is None


def test_pending_requests_expire_and_work_once():
    now = [0.0]
    pending = PendingRequests(lifetime_seconds=600, limit=2, clock=lambda: now[0])
    pending.add("a")
    assert pending.take("a") and not pending.take("a")
    pending.add("b")
    now[0] = 601
    assert not pending.take("b")
    for request_id in ("c", "d", "e"):
        pending.add(request_id)
    assert not pending.take("c")  # pushed out by the limit
    assert pending.take("e")


def test_replay_cache_forgets_after_expiry():
    now = [0.0]
    cache = ReplayCache(clock=lambda: now[0])
    assert cache.first_use("x", 100)
    assert not cache.first_use("x", 100)
    now[0] = 1000
    assert cache.first_use("x", 1100)


def test_parse_allowed_users():
    assert parse_allowed_users(None) == frozenset()
    assert parse_allowed_users(" Rod@Example.com, ,bob ") == {"rod@example.com", "bob"}


def test_read_idp_metadata(tmp_path):
    path = tmp_path / "md.xml"
    path.write_text("<x/>")
    assert read_idp_metadata(path=str(path)) == "<x/>"
    with pytest.raises(SamlError):
        read_idp_metadata(path=str(tmp_path / "missing.xml"))
    with pytest.raises(SamlError):
        read_idp_metadata(url="http://insecure.example.com/md")

    class Reply:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size):
            return self.data[:size]

    calls = []

    def opener(url, timeout):
        calls.append((url, timeout))
        return Reply(b"<md/>")

    assert read_idp_metadata(url="https://idp.example.com/md", opener=opener) == "<md/>"
    assert calls == [("https://idp.example.com/md", 10)]

    def failing(url, timeout):
        raise OSError("down")

    with pytest.raises(SamlError):
        read_idp_metadata(url="https://idp.example.com/md", opener=failing)


def test_provider_needs_a_redirect_endpoint_and_one_idp(tmp_path):
    idp = FakeIdp.create(tmp_path)
    with pytest.raises(SamlError, match="HTTP-Redirect"):
        SamlProvider(PUBLIC_ORIGIN, idp.metadata(redirect=False))
    with pytest.raises(SamlError):
        SamlProvider(PUBLIC_ORIGIN, "<not-metadata/>")
    with pytest.raises(SamlError, match="xmlsec1"):
        SamlProvider(PUBLIC_ORIGIN, idp.metadata(), xmlsec_binary="no-such-xmlsec1-binary")
