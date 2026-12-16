from __future__ import annotations

import dataclasses
import time
from pathlib import Path

import pytest
from fakes import FakeClock, FakeEC2, FakeMeshRunner, FakeSSM, make_instance

from dcv_start_page.app import App, PasswordAuth, Request, SamlAuth
from dcv_start_page.auth import RateLimiter, SecretSource, SessionCodec
from dcv_start_page.config import Config
from dcv_start_page.ec2 import Desktop, InstanceResolver
from dcv_start_page.events import EventLog, Throttle
from dcv_start_page.readiness import ReadinessChecker
from dcv_start_page.tailnet import MeshClient

INSTANCE_ID = "i-0123456789abcdef0"
TAG_KEY = "dcv-start-page"
TAG_VALUE = "desktop"
PASSWORD = "correct horse battery staple"
PUBLIC_ORIGIN = "https://start.example.com"
USER_ADDRESS = "100.64.0.20"


def base_config(tmp_path: Path, **overrides) -> Config:
    values = dict(
        tag_key=TAG_KEY, tag_value=TAG_VALUE, instance_id=None, resolve_cache_seconds=60.0,
        region="us-east-1", dcv_host="desktop.example.com", dcv_port=8443,
        dcv_session="console", dcv_web_path="/", dcv_check=False, dcv_check_timeout=3.0,
        bind="100.64.0.10", port=8443, tls_cert=None, tls_key=None, allow_plain_http=True,
        mode="tailnet", tailscale_bin="tailscale", password_param=None,
        signing_key_param=None, secret_refresh_seconds=300.0, session_hours=12.0,
        rate_limit_failures=5, rate_limit_window=900.0, rate_limit_global=50,
        public_origin=None, trusted_proxy=None, dns_zone_id=None, dns_profile=None,
        dns_node_name=None, dns_ttl=30, dns_settle_seconds=300.0,
        event_log=str(tmp_path / "events.jsonl"), title="Test desktop",
        idle_text="30 minutes",
    )
    values.update(overrides)
    return Config(**values)


@dataclasses.dataclass
class Harness:
    app: App
    ec2: FakeEC2
    events: EventLog
    mesh_runner: FakeMeshRunner
    clock: FakeClock
    config: Config
    ssm: FakeSSM | None = None
    password_source: SecretSource | None = None
    idp: object | None = None

    def request(self, method: str, path: str, headers: dict | None = None,
                body: bytes = b"", peer: str = USER_ADDRESS, tls: bool = True):
        return self.app.handle(Request(method, path, headers or {}, peer, body, tls))

    def event_lines(self) -> list[str]:
        path = Path(self.config.event_log)
        return path.read_text().splitlines() if path.exists() else []


def build_harness(tmp_path: Path, state: str = "stopped", ready_checks=("ok", "ok"),
                  mode: str = "tailnet", dcv_probe=None, **config_overrides) -> Harness:
    if mode == "password":
        config_overrides.setdefault("password_param", "/dcv-start-page/password")
        config_overrides.setdefault("public_origin", PUBLIC_ORIGIN)
        config_overrides.setdefault("bind", "127.0.0.1")
        config_overrides.setdefault("allow_plain_http", False)
    if mode == "saml":
        config_overrides.setdefault("public_origin", PUBLIC_ORIGIN)
        config_overrides.setdefault("bind", "127.0.0.1")
        config_overrides.setdefault("allow_plain_http", False)
    config = base_config(tmp_path, mode=mode, **config_overrides)
    # SAML assertions carry real timestamps, so the SAML harness starts at the real time.
    clock = FakeClock(time.time()) if mode == "saml" else FakeClock()
    events = EventLog(config.event_log, clock=clock)
    ec2 = FakeEC2([make_instance(INSTANCE_ID, state, {TAG_KEY: TAG_VALUE})])
    if ready_checks is not None:
        ec2.statuses[INSTANCE_ID] = ready_checks
    resolver = InstanceResolver(ec2, events, tag_key=TAG_KEY, tag_value=TAG_VALUE,
                                cache_seconds=60.0, clock=clock)
    desktop = Desktop(ec2, resolver)
    readiness = ReadinessChecker(desktop, events, Throttle(60.0, clock), dcv_probe=dcv_probe)
    mesh_runner = FakeMeshRunner()
    mesh_runner.add_user(USER_ADDRESS, "alice@example.com", "alice-laptop")
    mesh = MeshClient("tailscale", runner=mesh_runner)
    ssm = None
    password_source = None
    password_auth = None
    if mode == "password":
        ssm = FakeSSM({"/dcv-start-page/password": PASSWORD})
        password_source = SecretSource(ssm, "/dcv-start-page/password", events, 300.0,
                                       clock=clock)
        password_source.load()
        key = b"k" * 32
        codec = SessionCodec(password_source.get, lambda: key, 12 * 3600, clock=clock)
        limiter = RateLimiter(5, 900.0, 50, clock=clock)
        password_auth = PasswordAuth(password_source, codec, limiter)
    saml_auth = None
    idp = None
    if mode == "saml":
        from saml_idp import FakeIdp

        from dcv_start_page.saml import (
            RequestCookieCodec,
            SamlProvider,
            SamlSessionCodec,
            parse_allowed_users,
        )

        idp = FakeIdp.create(tmp_path / "idp")
        provider = SamlProvider(config.public_origin, idp.metadata())
        allowed = parse_allowed_users(config.saml_allowed_users)
        key = b"k" * 32
        saml_codec = SamlSessionCodec(lambda: key, provider.entity_id, 12 * 3600, clock=clock)
        requests = RequestCookieCodec(lambda: key, clock=clock)
        saml_auth = SamlAuth(provider, saml_codec, requests, allowed)
    app = App(config, desktop, readiness, events,
              mesh=mesh if mode == "tailnet" else None,
              password_auth=password_auth, clock=clock, saml_auth=saml_auth)
    return Harness(app, ec2, events, mesh_runner, clock, config, ssm, password_source, idp)


@pytest.fixture
def harness(tmp_path):
    return build_harness(tmp_path)
