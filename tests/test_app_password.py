import json
from urllib.parse import urlencode

import pytest
from conftest import PASSWORD, PUBLIC_ORIGIN, build_harness

from dcv_start_page import auth
from dcv_start_page.auth import (
    COOKIE_NAME,
    RateLimiter,
    SessionCodec,
    client_address,
    password_matches,
    read_cookie,
)

ORIGIN = {"Origin": PUBLIC_ORIGIN}
PEER = "203.0.113.10"


def header(response, name):
    return [value for key, value in response.headers if key.lower() == name.lower()]


def login(harness, password=PASSWORD, name="", peer=PEER, headers=None):
    form = urlencode({"password": password, "name": name}).encode()
    return harness.request("POST", "/login", dict(ORIGIN if headers is None else headers),
                           form, peer=peer)


def cookie_from(response):
    set_cookie = header(response, "Set-Cookie")[0]
    return set_cookie.split(";", 1)[0].split("=", 1)[1]


def with_cookie(value, extra=None):
    headers = {"Cookie": f"{COOKIE_NAME}={value}"}
    headers.update(extra or {})
    return headers


@pytest.fixture
def harness(tmp_path):
    return build_harness(tmp_path, mode="password")


def test_right_password_sets_a_hardened_cookie(harness):
    response = login(harness)
    assert response.status == 303
    assert header(response, "Location") == ["/"]
    set_cookie = header(response, "Set-Cookie")[0]
    assert set_cookie.startswith(f"{COOKIE_NAME}=")
    for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/", f"Max-Age={12 * 3600}"):
        assert flag in set_cookie
    record = [json.loads(line) for line in harness.event_lines()][-1]
    assert record["event"] == "signin_succeeded"


def test_session_gives_access(harness):
    cookie = cookie_from(login(harness, name="Bob"))
    response = harness.request("GET", "/", with_cookie(cookie))
    assert response.status == 200
    text = response.body.decode()
    assert "Signed in as Bob (session " in text
    assert 'action="/logout"' in text
    assert harness.request("GET", "/api/status", with_cookie(cookie)).status == 200


def test_wrong_password(harness):
    response = login(harness, password="wrong")
    assert response.status == 401
    assert "That password is not right." in response.body.decode()
    assert header(response, "Set-Cookie") == []
    record = [json.loads(line) for line in harness.event_lines()][-1]
    assert record == {"ts": record["ts"], "event": "signin_failed", "source": PEER}


def test_constant_time_comparison_is_used(harness, monkeypatch):
    calls = []
    real = auth.hmac.compare_digest

    def spy(left, right):
        calls.append((len(left), len(right)))
        return real(left, right)

    monkeypatch.setattr(auth.hmac, "compare_digest", spy)
    assert not password_matches("short", "a much longer password value")
    assert password_matches("same", "same")
    # Fixed-length digests: lengths never depend on the inputs.
    assert calls == [(32, 32), (32, 32)]
    calls.clear()
    login(harness, password="x")
    assert (32, 32) in calls


def test_without_session(harness):
    response = harness.request("GET", "/")
    assert response.status == 303 and header(response, "Location") == ["/login"]
    response = harness.request("GET", "/api/status")
    assert response.status == 401 and response.content_type == "application/json"
    response = harness.request("GET", "/connection-file")
    assert response.status == 303
    response = harness.request("POST", "/api/start", dict(ORIGIN))
    assert response.status == 303 and header(response, "Location") == ["/login"]
    assert harness.ec2.start_calls == []


def test_login_form(harness):
    response = harness.request("GET", "/login")
    assert response.status == 200
    text = response.body.decode()
    assert 'type="password"' in text and 'method="post"' in text


def test_start_with_session_records_password_identity(harness):
    cookie = cookie_from(login(harness, name="Bob <b>"))
    response = harness.request("POST", "/api/start", with_cookie(cookie, ORIGIN), peer=PEER)
    assert response.status == 303
    record = [json.loads(line) for line in harness.event_lines() if '"started"' in line][0]
    assert record["identity"].startswith("password session ")
    assert len(record["identity"].split()[-1]) == 8
    assert record["display_name"] == "Bob <b>"
    assert record["source"] == PEER
    harness.ec2.set_state("i-0123456789abcdef0", "pending")
    text = harness.request("GET", "/", with_cookie(cookie)).body.decode()
    assert "Started by Bob &lt;b&gt;" in text


def test_tampered_cookie_goes_to_sign_in(harness):
    cookie = cookie_from(login(harness))
    payload, signature = cookie.rsplit(".", 1)
    parts = payload.split(".")
    parts[2] = str(int(parts[2]) + 999999)  # extend the expiry
    forged = ".".join(parts) + "." + signature
    for value in (forged, cookie[:-2] + "AA", "garbage", "", "a.b.c.d.e.f"):
        response = harness.request("GET", "/", with_cookie(value))
        assert response.status == 303, value
        assert header(response, "Location") == ["/login"]


def test_expired_cookie_goes_to_sign_in(harness):
    cookie = cookie_from(login(harness))
    harness.clock.advance(12 * 3600 - 1)
    assert harness.request("GET", "/", with_cookie(cookie)).status == 200
    harness.clock.advance(2)
    response = harness.request("GET", "/", with_cookie(cookie))
    assert response.status == 303 and header(response, "Location") == ["/login"]


def test_password_rotation_invalidates_sessions(harness):
    cookie = cookie_from(login(harness))
    harness.ssm.values["/dcv-start-page/password"] = "a brand new password"
    harness.clock.advance(301)  # past the refresh interval
    assert harness.request("GET", "/", with_cookie(cookie)).status == 303
    assert login(harness).status == 401
    assert login(harness, password="a brand new password").status == 303


def test_refresh_failure_keeps_last_good_password(harness):
    from fakes import client_error

    cookie = cookie_from(login(harness))
    harness.ssm.error = client_error("ThrottlingException", "slow down")
    harness.clock.advance(301)
    assert harness.request("GET", "/", with_cookie(cookie)).status == 200
    events = [json.loads(line)["event"] for line in harness.event_lines()]
    assert "secret_refresh_failed" in events


def test_rate_limit_and_retry_after(harness):
    for _ in range(5):
        assert login(harness, password="wrong").status == 401
    response = login(harness)  # even the right password is refused while limited
    assert response.status == 429
    retry_after = int(header(response, "Retry-After")[0])
    assert 0 < retry_after <= 900
    assert login(harness, peer="203.0.113.11").status == 303  # other addresses unaffected
    harness.clock.advance(retry_after)
    assert login(harness).status == 303
    events = [json.loads(line)["event"] for line in harness.event_lines()]
    assert "rate_limited" in events


def test_successful_sign_ins_do_not_count(harness):
    for _ in range(10):
        assert login(harness).status == 303


def test_global_rate_limit():
    from fakes import FakeClock

    clock = FakeClock(0)
    limiter = RateLimiter(per_address=5, window_seconds=900, global_limit=3, clock=clock)
    for index in range(3):
        limiter.record_failure(f"198.51.100.{index}")
    assert limiter.retry_after("198.51.100.200") > 0
    clock.advance(900)
    assert limiter.retry_after("198.51.100.200") == 0


@pytest.mark.parametrize("headers", [
    {},
    {"Origin": "https://evil.example.com"},
    {"Origin": "http://start.example.com"},
    {"Referer": "https://evil.example.com/login"},
])
def test_origin_check_on_login(harness, headers):
    assert login(harness, headers=headers).status == 403


def test_referer_accepted_on_login(harness):
    assert login(harness, headers={"Referer": f"{PUBLIC_ORIGIN}/login"}).status == 303


def test_origin_check_on_start_and_logout(harness):
    cookie = cookie_from(login(harness))
    evil = {"Origin": "https://evil.example.com"}
    assert harness.request("POST", "/api/start", with_cookie(cookie, evil)).status == 403
    assert harness.ec2.start_calls == []
    assert harness.request("POST", "/logout", with_cookie(cookie, evil)).status == 403


def test_logout_clears_the_cookie(harness):
    cookie = cookie_from(login(harness))
    response = harness.request("POST", "/logout", with_cookie(cookie, ORIGIN))
    assert response.status == 303
    assert header(response, "Location") == ["/login"]
    assert "Max-Age=0" in header(response, "Set-Cookie")[0]


def test_no_secret_in_any_log_line(harness):
    login(harness, password="wrong guess value")
    response = login(harness)
    cookie = cookie_from(response)
    harness.request("POST", "/api/start", with_cookie(cookie, ORIGIN))
    harness.request("GET", "/", with_cookie(cookie))
    log_text = "\n".join(harness.event_lines())
    import hashlib

    for secret in (PASSWORD, "wrong guess value", cookie, cookie.rsplit(".", 1)[1],
                   hashlib.sha256(PASSWORD.encode()).hexdigest(), "k" * 32):
        assert secret not in log_text
    assert "signin_failed" in log_text and "started" in log_text


def test_trusted_proxy_forwarded_header(tmp_path):
    proxy = "10.0.0.5"
    harness = build_harness(tmp_path, mode="password", trusted_proxy=proxy)
    headers = dict(ORIGIN, **{"X-Forwarded-For": "198.51.100.7"})
    form = urlencode({"password": "wrong"}).encode()
    harness.request("POST", "/login", headers, form, peer=proxy)
    record = [json.loads(line) for line in harness.event_lines()][-1]
    assert record["source"] == "198.51.100.7"
    # An untrusted peer cannot choose its address.
    harness.request("POST", "/login", headers, form, peer="203.0.113.50")
    record = [json.loads(line) for line in harness.event_lines()][-1]
    assert record["source"] == "203.0.113.50"


def test_client_address_takes_rightmost_valid_entry():
    headers = {"X-Forwarded-For": "1.2.3.4, 198.51.100.7"}
    assert client_address("10.0.0.5", headers, "10.0.0.5") == "198.51.100.7"
    assert client_address("10.0.0.6", headers, "10.0.0.5") == "10.0.0.6"
    assert client_address("10.0.0.5", {}, "10.0.0.5") == "10.0.0.5"


def test_read_cookie():
    assert read_cookie(f"a=1; {COOKIE_NAME}=xyz; b=2") == "xyz"
    assert read_cookie("a=1") is None
    assert read_cookie(None) is None


def test_signing_key_too_short_rejects_everything():
    codec = SessionCodec(lambda: PASSWORD, lambda: b"short", 3600)
    assert codec.verify("v1.1.2.abc.." + "x") is None
    with pytest.raises(auth.SecretError):
        codec.issue()


def test_display_name_is_cleaned():
    assert auth.clean_display_name("  Bob\x00\n  Smith ") == "Bob Smith"
    assert len(auth.clean_display_name("x" * 500)) == 64
