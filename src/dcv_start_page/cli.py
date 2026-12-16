"""Command-line entry point: validate, build, bind, serve."""

from __future__ import annotations

import os
import secrets
import signal
import sys
import threading
from collections.abc import Sequence

from dcv_start_page import __version__
from dcv_start_page.config import Config, ConfigError, load_config
from dcv_start_page.events import EventLog, Throttle

EXIT_CONFIG = 2
EXIT_STARTUP = 1
AWS_CONNECT_TIMEOUT = 5
AWS_READ_TIMEOUT = 30


def _aws_config():
    from botocore.config import Config as BotoConfig

    return BotoConfig(
        connect_timeout=AWS_CONNECT_TIMEOUT,
        read_timeout=AWS_READ_TIMEOUT,
        retries={"max_attempts": 2, "mode": "standard"},
    )


def _signing_key(config: Config, ssm_client, events: EventLog):
    """The cookie signing key: from SSM when --signing-key-param is set, else random."""
    from dcv_start_page.auth import SecretError, SecretSource

    if config.signing_key_param:
        key_source = SecretSource(ssm_client, config.signing_key_param, events,
                                  config.secret_refresh_seconds)
        try:
            key_source.load()
        except SecretError as error:
            raise RuntimeError(str(error)) from error
        if len(key_source.get().encode("utf-8")) < 32:
            raise RuntimeError(f"{config.signing_key_param} must hold 32 bytes or more")

        def signing_key() -> bytes:
            return key_source.get().encode("utf-8")

        return signing_key
    random_key = secrets.token_bytes(32)

    def random_signing_key() -> bytes:
        return random_key

    return random_signing_key


def build_saml_auth(config: Config, signing_key):
    """Read the IdP metadata and build the SAML provider. Raises RuntimeError."""
    from dcv_start_page.app import SamlAuth
    from dcv_start_page.saml import (
        RequestCookieCodec,
        SamlError,
        SamlProvider,
        SamlSessionCodec,
        parse_allowed_users,
        quiet_library_logging,
        read_idp_metadata,
    )

    # pysaml2 logs decoded responses (NameID, attributes) on errors; keep them off stderr.
    quiet_library_logging()
    try:
        metadata = read_idp_metadata(url=config.saml_idp_metadata_url,
                                     path=config.saml_idp_metadata_file)
        provider = SamlProvider(config.public_origin, metadata, config.saml_xmlsec_binary)
    except SamlError as error:
        raise RuntimeError(f"SAML: {error}") from error
    allowed = parse_allowed_users(config.saml_allowed_users)
    binding = provider.entity_id + "\n" + ",".join(sorted(allowed))
    codec = SamlSessionCodec(signing_key, binding, config.session_hours * 3600)
    return SamlAuth(provider, codec, RequestCookieCodec(signing_key), allowed)


def build_app(config: Config, events: EventLog):
    """Create the AWS clients and components. Raises RuntimeError on a startup refusal."""
    import boto3

    from dcv_start_page.app import App, PasswordAuth
    from dcv_start_page.auth import RateLimiter, SecretError, SecretSource, SessionCodec
    from dcv_start_page.dns_publish import DnsPublisher
    from dcv_start_page.ec2 import Desktop, InstanceResolver
    from dcv_start_page.readiness import ReadinessChecker, tls_probe
    from dcv_start_page.tailnet import MeshClient

    session = boto3.session.Session(region_name=config.region)
    ec2_client = session.client("ec2", config=_aws_config())
    resolver = InstanceResolver(
        ec2_client, events,
        tag_key=config.tag_key, tag_value=config.tag_value, instance_id=config.instance_id,
        cache_seconds=config.resolve_cache_seconds,
    )
    desktop = Desktop(ec2_client, resolver, host_tag=config.dcv_host_tag)
    mesh = MeshClient(config.tailscale_bin) if (
        config.mode == "tailnet" or config.dns_enabled) else None

    dns = None
    if config.dns_enabled:
        dns_session = boto3.session.Session(profile_name=config.dns_profile,
                                            region_name=config.region)
        dns = DnsPublisher(
            dns_session.client("route53", config=_aws_config()), mesh, events,
            zone_id=config.dns_zone_id, record_name=config.dcv_host,
            node_name=config.dns_node_name, ttl=config.dns_ttl,
            settle_seconds=config.dns_settle_seconds,
        )
    dcv_probe = None
    if config.dcv_check:
        def dcv_probe(host: str) -> bool:
            return tls_probe(host, config.dcv_port, config.dcv_check_timeout)

    readiness = ReadinessChecker(desktop, events, Throttle(60.0), dns=dns, dcv_probe=dcv_probe)

    password_auth = None
    if config.mode == "password":
        ssm_client = session.client("ssm", config=_aws_config())
        password = SecretSource(ssm_client, config.password_param, events,
                                config.secret_refresh_seconds)
        try:
            password.load()
        except SecretError as error:
            raise RuntimeError(str(error)) from error
        signing_key = _signing_key(config, ssm_client, events)
        codec = SessionCodec(password.get, signing_key, config.session_hours * 3600)
        limiter = RateLimiter(config.rate_limit_failures, config.rate_limit_window,
                              config.rate_limit_global)
        password_auth = PasswordAuth(password, codec, limiter)

    saml_auth = None
    if config.mode == "saml":
        ssm_client = (session.client("ssm", config=_aws_config())
                      if config.signing_key_param else None)
        saml_auth = build_saml_auth(config, _signing_key(config, ssm_client, events))

    return App(config, desktop, readiness, events, mesh=mesh, password_auth=password_auth,
               saml_auth=saml_auth)


def resolve_bind_address(config: Config) -> str:
    if config.bind:
        return config.bind
    if config.mode == "tailnet":
        from dcv_start_page.tailnet import MeshClient, MeshError

        try:
            return MeshClient(config.tailscale_bin).self_ipv4()
        except MeshError as error:
            raise RuntimeError(f"cannot find this host's mesh address: {error}") from error
    return "0.0.0.0"  # noqa: S104 - password and SAML modes; the operator can set --bind


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        config = load_config(arguments, os.environ)
    except ConfigError as error:
        print("dcv-start-page: configuration is not valid:", file=sys.stderr)
        for problem in error.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_CONFIG
    except SystemExit as exit_request:  # -h, --version, or an argparse usage error
        code = exit_request.code
        return code if isinstance(code, int) else EXIT_CONFIG

    if config.check_config:
        print(f"dcv-start-page {__version__}: configuration is valid "
              f"(mode {config.mode}, target {config.target_label})")
        return 0

    events = EventLog(config.event_log)
    try:
        address = resolve_bind_address(config)
        app = build_app(config, events)
    except RuntimeError as error:
        print(f"dcv-start-page: refusing to start: {error}", file=sys.stderr)
        return EXIT_STARTUP

    from dcv_start_page.server import StartPageServer, make_tls_context

    try:
        tls_context = (make_tls_context(config.tls_cert, config.tls_key)
                       if config.tls_enabled else None)
        server = StartPageServer(address, config.port, app, tls_context)
    except (OSError, ValueError) as error:
        print(f"dcv-start-page: refusing to start: {error}", file=sys.stderr)
        return EXIT_STARTUP

    events.write("listening", address=address, port=config.port, target=config.target_label,
                 tls=config.tls_enabled, mode=config.mode, version=__version__)
    print(f"dcv-start-page {__version__} listening on {address}:{config.port} "
          f"({'https' if config.tls_enabled else 'http'}, mode {config.mode})", flush=True)

    def stop(signal_number, frame):  # noqa: ANN001, ARG001
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0
