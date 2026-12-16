"""Configuration from environment variables and command-line flags. Flags win."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from dcv_start_page import __version__

ENV_PREFIX = "DCVSP_"
MODES = ("tailnet", "password", "saml")
SESSION_MODES = ("password", "saml")
INSTANCE_ID_PATTERN = re.compile(r"^i-[0-9a-f]{8,17}$")
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
WEB_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9_./-]*$")
ZONE_ID_PATTERN = re.compile(r"^(/hostedzone/)?Z[A-Z0-9]{1,32}$")
REGION_PATTERN = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d$")


class ConfigError(Exception):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Option:
    dest: str
    kind: str  # str, int, float, bool
    default: object
    help: str
    group: str
    metavar: str | None = None

    @property
    def flag(self) -> str:
        return "--" + self.dest.replace("_", "-")

    @property
    def env(self) -> str:
        return ENV_PREFIX + self.dest.upper()


OPTIONS: tuple[Option, ...] = (
    # Target
    Option("tag_key", "str", None, "EC2 tag key that identifies the desktop (preferred).",
           "target", "KEY"),
    Option("tag_value", "str", None, "EC2 tag value that identifies the desktop.",
           "target", "VALUE"),
    Option("instance_id", "str", None,
           "Fixed instance id, used only when no tag is given (fallback).", "target", "ID"),
    Option("resolve_cache_seconds", "float", 60.0,
           "Seconds to cache the resolved instance id.", "target", "SECONDS"),
    Option("region", "str", None,
           "AWS region. Falls back to AWS_REGION, then AWS_DEFAULT_REGION.", "target", "REGION"),
    # DCV
    Option("dcv_host", "str", None,
           "Host name of the DCV server that users connect to. With several desktops, each "
           "one's own host tag (--dcv-host-tag) is used instead.", "dcv", "HOST"),
    Option("dcv_host_tag", "str", "DcvHost",
           "Instance tag that holds a desktop's own DCV host name.", "dcv", "KEY"),
    Option("dcv_port", "int", 443, "DCV port.", "dcv", "PORT"),
    Option("dcv_session", "str", "console", "DCV session id.", "dcv", "ID"),
    Option("dcv_web_path", "str", "/", "DCV web URL path.", "dcv", "PATH"),
    Option("dcv_check", "bool", True,
           "Require a TLS connection to the DCV endpoint before offering a connection.",
           "dcv"),
    Option("dcv_check_timeout", "float", 3.0, "Timeout in seconds for the DCV check.",
           "dcv", "SECONDS"),
    # Listener
    Option("bind", "str", None,
           "Listen address. Tailnet mode: the host's own mesh IPv4 when not set; wildcard "
           "addresses are refused. Password and SAML modes: 0.0.0.0 when not set.",
           "listener", "ADDR"),
    Option("port", "int", 443, "Listen port.", "listener", "PORT"),
    Option("tls_cert", "str", None, "Path to the TLS certificate chain (PEM).",
           "listener", "PATH"),
    Option("tls_key", "str", None, "Path to the TLS private key (PEM).", "listener", "PATH"),
    Option("allow_plain_http", "bool", False,
           "Tailnet mode only: allow plain HTTP when no certificate is given.", "listener"),
    # Identity
    Option("mode", "str", "tailnet", "Identity mode: tailnet, password or saml.", "identity",
           "MODE"),
    Option("tailscale_bin", "str", "tailscale", "Path to the mesh client binary.",
           "identity", "PATH"),
    Option("password_param", "str", None,
           "Password mode: SSM SecureString parameter that holds the password.",
           "identity", "NAME"),
    Option("signing_key_param", "str", None,
           "Password and SAML modes: optional SSM SecureString with the cookie signing key "
           "(32 bytes or more). A random key is made at start when not set.",
           "identity", "NAME"),
    Option("secret_refresh_seconds", "float", 300.0,
           "Password and SAML modes: seconds between re-reads of the SSM parameters.",
           "identity", "SECONDS"),
    Option("session_hours", "float", 12.0,
           "Password and SAML modes: session lifetime in hours.", "identity", "HOURS"),
    Option("rate_limit_failures", "int", 5,
           "Password mode: failed sign-ins allowed per source address in one window.",
           "identity", "N"),
    Option("rate_limit_window", "float", 900.0,
           "Password mode: rate-limit window in seconds.", "identity", "SECONDS"),
    Option("rate_limit_global", "int", 50,
           "Password mode: failed sign-ins allowed from all addresses in one window.",
           "identity", "N"),
    Option("public_origin", "str", None,
           "Public origin of the page, for example https://desktop.example.com. Required in "
           "password and SAML modes; in SAML mode it gives the entity id and the ACS URL. "
           "Tailnet mode: when not set, the Host header is the origin.",
           "identity", "URL"),
    Option("trusted_proxy", "str", None,
           "Password and SAML modes: address of a trusted reverse proxy. Its "
           "X-Forwarded-For header "
           "then gives the source address.", "identity", "ADDR"),
    Option("saml_idp_metadata_url", "str", None,
           "SAML mode: https URL of the identity provider's SAML metadata, read at start.",
           "identity", "URL"),
    Option("saml_idp_metadata_file", "str", None,
           "SAML mode: file with the identity provider's SAML metadata (instead of the URL).",
           "identity", "PATH"),
    Option("saml_allowed_users", "str", None,
           "SAML mode: optional comma list of users (NameID or e-mail) allowed to sign in. "
           "The identity provider's assignment is the main control.", "identity", "LIST"),
    Option("saml_xmlsec_binary", "str", "xmlsec1",
           "SAML mode: the xmlsec1 program that checks XML signatures.", "identity", "PATH"),
    # DNS publishing
    Option("dns_zone_id", "str", None,
           "Route 53 hosted zone id. Setting it turns on DNS publishing of the desktop's "
           "mesh address under the DCV host name.", "dns", "ZONE"),
    Option("dns_profile", "str", None,
           "AWS profile (assumes the DNS publisher role) for the DNS calls.", "dns", "PROFILE"),
    Option("dns_node_name", "str", None, "Expected mesh node name of the desktop.",
           "dns", "NAME"),
    Option("dns_ttl", "int", 30, "TTL in seconds of the published A record.", "dns",
           "SECONDS"),
    Option("dns_settle_seconds", "float", 300.0,
           "Seconds to wait after the change is in sync before DNS counts as ready.",
           "dns", "SECONDS"),
    # Other
    Option("event_log", "str", "/var/log/dcv-start-page/events.jsonl",
           "Path of the JSON-lines event log.", "other", "PATH"),
    Option("title", "str", "Remote desktop", "Page title.", "other", "TEXT"),
    Option("idle_text", "str", "a period",
           "Wording for the idle period, as in \"stops itself after <text> with nobody "
           "connected\".", "other", "TEXT"),
)

GROUP_TITLES = {
    "target": "Target instance",
    "dcv": "DCV",
    "listener": "Listener and TLS",
    "identity": "Identity mode",
    "dns": "DNS publishing (off by default)",
    "other": "Event log and display text",
}

USAGE_EXAMPLES = """\
examples:
  Tailnet mode (listens on the host's own mesh address, attributes starts to mesh users):
    dcv-start-page --mode tailnet --region us-east-1 \\
      --tag-key <tag-key> --tag-value <tag-value> \\
      --dcv-host desktop.example.com \\
      --tls-cert /etc/dcv-start-page/tls/fullchain.pem \\
      --tls-key /etc/dcv-start-page/tls/privkey.pem

  Password mode (public HTTPS, shared password in SSM Parameter Store):
    dcv-start-page --mode password --region us-east-1 \\
      --tag-key <tag-key> --tag-value <tag-value> \\
      --dcv-host desktop.example.com \\
      --bind 0.0.0.0 --public-origin https://start.example.com \\
      --password-param /dcv-start-page/password \\
      --tls-cert /etc/dcv-start-page/tls/fullchain.pem \\
      --tls-key /etc/dcv-start-page/tls/privkey.pem

  SAML mode (public HTTPS, sign-in through IAM Identity Center or another SAML 2.0 IdP):
    dcv-start-page --mode saml --region us-east-1 \\
      --tag-key <tag-key> --tag-value <tag-value> \\
      --dcv-host desktop.example.com \\
      --bind 0.0.0.0 --public-origin https://start.example.com \\
      --saml-idp-metadata-url <metadata-url> \\
      --tls-cert /etc/dcv-start-page/tls/fullchain.pem \\
      --tls-key /etc/dcv-start-page/tls/privkey.pem

Every option can also be set with the environment variable shown. Flags win.
Boolean variables take 1/true/yes/on or 0/false/no/off.
"""


@dataclass(frozen=True)
class Config:
    tag_key: str | None
    tag_value: str | None
    instance_id: str | None
    resolve_cache_seconds: float
    region: str | None
    dcv_host: str | None
    dcv_port: int
    dcv_session: str
    dcv_web_path: str
    dcv_check: bool
    dcv_check_timeout: float
    bind: str | None
    port: int
    tls_cert: str | None
    tls_key: str | None
    allow_plain_http: bool
    mode: str
    tailscale_bin: str
    password_param: str | None
    signing_key_param: str | None
    secret_refresh_seconds: float
    session_hours: float
    rate_limit_failures: int
    rate_limit_window: float
    rate_limit_global: int
    public_origin: str | None
    trusted_proxy: str | None
    dns_zone_id: str | None
    dns_profile: str | None
    dns_node_name: str | None
    dns_ttl: int
    dns_settle_seconds: float
    event_log: str
    title: str
    idle_text: str
    check_config: bool = False
    dcv_host_tag: str = "DcvHost"
    saml_idp_metadata_url: str | None = None
    saml_idp_metadata_file: str | None = None
    saml_allowed_users: str | None = None
    saml_xmlsec_binary: str = "xmlsec1"

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    @property
    def dns_enabled(self) -> bool:
        return bool(self.dns_zone_id)

    @property
    def target_label(self) -> str:
        if self.tag_key:
            return f"tag:{self.tag_key}={self.tag_value}"
        return f"id:{self.instance_id}"


def _describe_default(option: Option) -> str:
    if option.default is None:
        return "not set"
    if option.kind == "bool":
        return "on" if option.default else "off"
    if isinstance(option.default, float) and option.default.is_integer():
        return str(int(option.default))
    return str(option.default)


class _Formatter(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=32, width=100)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dcv-start-page",
        description="Self-service start page for an idle-stopped Amazon DCV desktop on EC2.",
        epilog=USAGE_EXAMPLES,
        formatter_class=_Formatter,
        add_help=False,
        allow_abbrev=False,
    )
    general = parser.add_argument_group("General")
    general.add_argument("-h", "-help", "--help", action="help",
                         help="Print this help and exit.")
    general.add_argument("--version", action="version", version=f"dcv-start-page {__version__}",
                         help="Print the version and exit.")
    general.add_argument("--check-config", action="store_true", default=False,
                         help="Validate the configuration and exit without binding a socket.")
    groups: dict[str, argparse._ArgumentGroup] = {}
    for option in OPTIONS:
        group = groups.get(option.group)
        if group is None:
            group = parser.add_argument_group(GROUP_TITLES[option.group])
            groups[option.group] = group
        help_text = f"{option.help} [env {option.env}; default: {_describe_default(option)}]"
        if option.kind == "bool":
            group.add_argument(option.flag, dest=option.dest,
                               action=argparse.BooleanOptionalAction, default=None,
                               help=help_text)
        else:
            group.add_argument(option.flag, dest=option.dest, default=None,
                               metavar=option.metavar, help=help_text)
    return parser


def usage_text() -> str:
    return build_parser().format_help()


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _convert(option: Option, raw: object, source: str, problems: list[str]) -> object:
    if option.kind == "bool":
        if isinstance(raw, bool):
            return raw
        text = str(raw).strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
        problems.append(f"{source}: expected a boolean, got {raw!r}")
        return option.default
    if option.kind == "int":
        try:
            return int(str(raw).strip())
        except ValueError:
            problems.append(f"{source}: expected an integer, got {raw!r}")
            return option.default
    if option.kind == "float":
        try:
            return float(str(raw).strip())
        except ValueError:
            problems.append(f"{source}: expected a number, got {raw!r}")
            return option.default
    text = str(raw).strip()
    return text or None


def load_config(argv: Sequence[str], environ: Mapping[str, str] | None = None) -> Config:
    """Parse flags and environment, then validate. Raises ConfigError with every problem."""
    environ = os.environ if environ is None else environ
    namespace = build_parser().parse_args(list(argv))
    problems: list[str] = []
    values: dict[str, object] = {}
    for option in OPTIONS:
        flag_value = getattr(namespace, option.dest)
        if flag_value is not None:
            values[option.dest] = _convert(option, flag_value, option.flag, problems)
        elif environ.get(option.env, "").strip() != "":
            values[option.dest] = _convert(option, environ[option.env], option.env, problems)
        else:
            values[option.dest] = option.default
    if values["region"] is None:
        values["region"] = (environ.get("AWS_REGION") or environ.get("AWS_DEFAULT_REGION")
                            or None)
    values["check_config"] = bool(namespace.check_config)
    config = Config(**values)  # type: ignore[arg-type]
    problems.extend(validate(config))
    if problems:
        raise ConfigError(problems)
    return config


def normalise_origin(text: str) -> str | None:
    """Return scheme://host[:port] in lower case, without a default port, or None."""
    try:
        parts = urlsplit(text.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if parts.scheme == "https" else 80
    if port is None or port == default_port:
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _check_file(label: str, path: str | None, problems: list[str]) -> None:
    if path is None:
        return
    if not os.path.isfile(path):
        problems.append(f"{label}: file not found: {path}")
    elif not os.access(path, os.R_OK):
        problems.append(f"{label}: file not readable: {path}")


def _validate_saml(config: Config) -> list[str]:
    problems: list[str] = []
    url = config.saml_idp_metadata_url
    path = config.saml_idp_metadata_file
    if bool(url) == bool(path):
        problems.append("saml mode needs exactly one of --saml-idp-metadata-url and "
                        "--saml-idp-metadata-file")
    if url:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            problems.append(f"--saml-idp-metadata-url must be an https URL: {url!r}")
    _check_file("--saml-idp-metadata-file", path, problems)
    if config.saml_allowed_users is not None:
        for user in config.saml_allowed_users.split(","):
            user = user.strip()
            if user and (len(user) > 256 or any(character.isspace() for character in user)):
                problems.append(f"--saml-allowed-users has a value that is not a user: {user!r}")
    if not config.saml_xmlsec_binary:
        problems.append("--saml-xmlsec-binary is required in saml mode")
    elif shutil.which(config.saml_xmlsec_binary) is None:
        problems.append(f"--saml-xmlsec-binary not found: {config.saml_xmlsec_binary!r} "
                        "(install the xmlsec1 package)")
    return problems


def validate(config: Config) -> list[str]:
    problems: list[str] = []

    # Target
    if config.tag_key or config.tag_value:
        if not (config.tag_key and config.tag_value):
            problems.append("--tag-key and --tag-value must be given together")
    elif not config.instance_id:
        problems.append("no target: give --tag-key and --tag-value (preferred) or --instance-id")
    if config.instance_id and not INSTANCE_ID_PATTERN.match(config.instance_id):
        problems.append(f"--instance-id is not an EC2 instance id: {config.instance_id!r}")
    if config.resolve_cache_seconds < 0:
        problems.append("--resolve-cache-seconds must be 0 or more")
    if not config.region:
        problems.append("no AWS region: give --region or set AWS_REGION")
    elif not REGION_PATTERN.match(config.region):
        problems.append(f"--region does not look like an AWS region: {config.region!r}")

    # DCV
    if not config.dcv_host:
        problems.append("--dcv-host is required")
    elif not HOSTNAME_PATTERN.match(config.dcv_host):
        problems.append(f"--dcv-host is not a valid host name: {config.dcv_host!r}")
    if not config.dcv_host_tag or len(config.dcv_host_tag) > 128:
        problems.append("--dcv-host-tag must be 1-128 characters")
    if not 1 <= config.dcv_port <= 65535:
        problems.append("--dcv-port must be 1-65535")
    if not SESSION_ID_PATTERN.match(config.dcv_session or ""):
        problems.append("--dcv-session may contain only letters, digits, '.', '_' and '-'")
    if not WEB_PATH_PATTERN.match(config.dcv_web_path or ""):
        problems.append("--dcv-web-path must start with '/' and contain only URL-safe characters")
    if not 0 < config.dcv_check_timeout <= 30:
        problems.append("--dcv-check-timeout must be more than 0 and at most 30")

    # Listener
    if not 1 <= config.port <= 65535:
        problems.append("--port must be 1-65535")
    if config.bind is not None:
        if not _is_ip(config.bind):
            problems.append(f"--bind must be an IP address: {config.bind!r}")
        elif config.mode == "tailnet" and ipaddress.ip_address(config.bind).is_unspecified:
            problems.append(
                f"--bind {config.bind} is a wildcard address; tailnet mode needs one explicit "
                "address so that the caller's mesh address is real"
            )
    if bool(config.tls_cert) != bool(config.tls_key):
        problems.append("--tls-cert and --tls-key must be given together")
    _check_file("--tls-cert", config.tls_cert, problems)
    _check_file("--tls-key", config.tls_key, problems)

    # Mode
    if config.mode not in MODES:
        problems.append(f"--mode must be one of {', '.join(MODES)}, got {config.mode!r}")
    if config.mode == "tailnet":
        if not config.tls_enabled and not config.allow_plain_http:
            problems.append(
                "tailnet mode without --tls-cert/--tls-key needs --allow-plain-http"
            )
        if not config.tailscale_bin:
            problems.append("--tailscale-bin is required in tailnet mode")
    if config.mode in SESSION_MODES:
        mode = config.mode
        if not config.tls_enabled:
            problems.append(f"{mode} mode requires TLS: give --tls-cert and --tls-key")
        if config.allow_plain_http:
            problems.append(f"--allow-plain-http is not allowed in {mode} mode")
        if not config.public_origin:
            problems.append(f"{mode} mode requires --public-origin")
        if config.session_hours <= 0:
            problems.append("--session-hours must be more than 0")
        if config.secret_refresh_seconds <= 0:
            problems.append("--secret-refresh-seconds must be more than 0")
        if config.trusted_proxy is not None and not _is_ip(config.trusted_proxy):
            problems.append(f"--trusted-proxy must be an IP address: {config.trusted_proxy!r}")
    if config.mode == "password":
        if not config.password_param:
            problems.append("password mode requires --password-param")
        if config.rate_limit_failures < 1 or config.rate_limit_global < 1:
            problems.append("--rate-limit-failures and --rate-limit-global must be 1 or more")
        if config.rate_limit_window <= 0:
            problems.append("--rate-limit-window must be more than 0")
    if config.mode == "saml":
        problems.extend(_validate_saml(config))
    if config.public_origin is not None:
        origin = normalise_origin(config.public_origin)
        if origin is None:
            problems.append(f"--public-origin is not an origin: {config.public_origin!r}")
        elif config.mode in SESSION_MODES and not origin.startswith("https://"):
            problems.append(f"--public-origin must use https in {config.mode} mode")

    # DNS
    if config.dns_zone_id or config.dns_node_name or config.dns_profile:
        if not (config.dns_zone_id and config.dns_node_name and config.dns_profile):
            problems.append(
                "DNS publishing needs --dns-zone-id, --dns-node-name and --dns-profile together"
            )
        if config.dns_zone_id and not ZONE_ID_PATTERN.match(config.dns_zone_id):
            problems.append(f"--dns-zone-id is not a hosted zone id: {config.dns_zone_id!r}")
        if not 1 <= config.dns_ttl <= 86400:
            problems.append("--dns-ttl must be 1-86400")
        if config.dns_settle_seconds < 0:
            problems.append("--dns-settle-seconds must be 0 or more")

    # Event log
    log_directory = os.path.dirname(os.path.abspath(config.event_log))
    if not os.path.isdir(log_directory):
        problems.append(f"--event-log directory does not exist: {log_directory}")
    return problems
