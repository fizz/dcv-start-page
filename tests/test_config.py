import pytest

from dcv_start_page import __version__
from dcv_start_page.cli import main
from dcv_start_page.config import OPTIONS, ConfigError, load_config, normalise_origin


@pytest.fixture
def tls_files(tmp_path):
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    cert.write_text("placeholder")
    key.write_text("placeholder")
    return str(cert), str(key)


def tailnet_args(tmp_path, *extra):
    return ["--mode", "tailnet", "--region", "us-east-1", "--tag-key", "k", "--tag-value", "v",
            "--dcv-host", "desktop.example.com", "--bind", "100.64.0.10",
            "--allow-plain-http", "--event-log", str(tmp_path / "events.jsonl"), *extra]


def password_args(tmp_path, tls_files, *extra):
    cert, key = tls_files
    return ["--mode", "password", "--region", "us-east-1", "--tag-key", "k", "--tag-value", "v",
            "--dcv-host", "desktop.example.com", "--password-param", "/p",
            "--public-origin", "https://start.example.com", "--tls-cert", cert,
            "--tls-key", key, "--event-log", str(tmp_path / "events.jsonl"), *extra]


def problems_for(argv, environ=None):
    with pytest.raises(ConfigError) as raised:
        load_config(argv, environ or {})
    return "\n".join(raised.value.problems)


@pytest.mark.parametrize("flag", ["-h", "-help", "--help"])
def test_every_help_flag_prints_usage_and_exits_0(flag, capsys):
    assert main([flag]) == 0
    output = capsys.readouterr().out
    assert output.startswith("usage: dcv-start-page")
    for option in OPTIONS:
        assert option.flag in output, option.flag
        assert option.env in output, option.env
    assert "default: console" in output and "default: 443" in output
    assert "Tailnet mode" in output and "Password mode" in output and "SAML mode" in output
    assert "-help" in output


def test_help_wins_over_invalid_configuration(capsys):
    assert main(["--mode", "bogus", "-help"]) == 0
    assert "usage:" in capsys.readouterr().out


def test_version(capsys):
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"dcv-start-page {__version__}"


def test_check_config_exits_0_without_binding(tmp_path, capsys):
    assert main(tailnet_args(tmp_path, "--check-config")) == 0
    assert "configuration is valid" in capsys.readouterr().out


def test_invalid_configuration_exits_2_with_each_problem(tmp_path, capsys, monkeypatch):
    for name in ("AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    assert main(["--mode", "tailnet", "--event-log", str(tmp_path / "e.jsonl")]) == 2
    error = capsys.readouterr().err
    assert "no target" in error
    assert "no AWS region" in error
    assert "--dcv-host is required" in error


def test_tag_key_without_value(tmp_path):
    argv = tailnet_args(tmp_path)
    argv[argv.index("--tag-value") + 1] = ""
    assert "must be given together" in problems_for(argv)


def test_instance_id_fallback(tmp_path):
    argv = [item for item in tailnet_args(tmp_path)]
    for flag in ("--tag-key", "--tag-value"):
        index = argv.index(flag)
        del argv[index:index + 2]
    config = load_config(argv + ["--instance-id", "i-0123456789abcdef0"], {})
    assert config.instance_id == "i-0123456789abcdef0"
    assert "not an EC2 instance id" in problems_for(argv + ["--instance-id", "bogus"])


@pytest.mark.parametrize("wildcard", ["0.0.0.0", "::", "0::0"])
def test_wildcard_bind_refused_in_tailnet_mode(tmp_path, wildcard):
    argv = tailnet_args(tmp_path)
    argv[argv.index("--bind") + 1] = wildcard
    assert "wildcard" in problems_for(argv)


def test_wildcard_bind_allowed_in_password_mode(tmp_path, tls_files):
    config = load_config(password_args(tmp_path, tls_files, "--bind", "0.0.0.0"), {})
    assert config.bind == "0.0.0.0"


def test_tls_required_in_password_mode(tmp_path, tls_files):
    argv = password_args(tmp_path, tls_files)
    for flag in ("--tls-cert", "--tls-key"):
        index = argv.index(flag)
        del argv[index:index + 2]
    assert "password mode requires TLS" in problems_for(argv)
    assert "not allowed in password mode" in problems_for(argv + ["--allow-plain-http"])


def test_tls_files_must_exist(tmp_path, tls_files):
    argv = password_args(tmp_path, tls_files)
    argv[argv.index("--tls-key") + 1] = str(tmp_path / "missing.pem")
    assert "file not found" in problems_for(argv)


def test_plain_http_in_tailnet_needs_opt_in(tmp_path):
    argv = [item for item in tailnet_args(tmp_path) if item != "--allow-plain-http"]
    assert "--allow-plain-http" in problems_for(argv)


def test_password_mode_needs_parameter_and_origin(tmp_path, tls_files):
    argv = password_args(tmp_path, tls_files)
    for flag in ("--password-param", "--public-origin"):
        index = argv.index(flag)
        del argv[index:index + 2]
    problems = problems_for(argv)
    assert "--password-param" in problems and "--public-origin" in problems


def test_no_password_value_option_exists():
    assert not any(option.dest in ("password", "password_value") for option in OPTIONS)


def test_flags_win_over_environment(tmp_path):
    environ = {"DCVSP_DCV_PORT": "9443", "DCVSP_DCV_SESSION": "from-env"}
    config = load_config(tailnet_args(tmp_path, "--dcv-port", "8443"), environ)
    assert config.dcv_port == 8443
    assert config.dcv_session == "from-env"


def test_environment_only_configuration(tmp_path):
    environ = {
        "DCVSP_MODE": "tailnet", "DCVSP_REGION": "eu-west-1", "DCVSP_TAG_KEY": "k",
        "DCVSP_TAG_VALUE": "v", "DCVSP_DCV_HOST": "desktop.example.com",
        "DCVSP_BIND": "100.64.0.10", "DCVSP_ALLOW_PLAIN_HTTP": "yes",
        "DCVSP_DCV_CHECK": "off", "DCVSP_EVENT_LOG": str(tmp_path / "e.jsonl"),
    }
    config = load_config([], environ)
    assert config.region == "eu-west-1"
    assert config.allow_plain_http is True and config.dcv_check is False


def test_region_falls_back_to_aws_region(tmp_path):
    argv = tailnet_args(tmp_path)
    index = argv.index("--region")
    del argv[index:index + 2]
    assert load_config(argv, {"AWS_REGION": "us-west-2"}).region == "us-west-2"


def test_bad_values_are_reported(tmp_path):
    problems = problems_for(tailnet_args(tmp_path, "--dcv-port", "abc"),
                            {"DCVSP_DCV_CHECK": "maybe"})
    assert "expected an integer" in problems
    assert "expected a boolean" in problems


def test_dns_options_go_together(tmp_path):
    assert "together" in problems_for(tailnet_args(tmp_path, "--dns-zone-id", "Z0123456789"))
    config = load_config(tailnet_args(tmp_path, "--dns-zone-id", "Z0123456789",
                                      "--dns-node-name", "desktop", "--dns-profile", "dns"), {})
    assert config.dns_enabled


def test_dcv_host_is_validated(tmp_path):
    argv = tailnet_args(tmp_path)
    argv[argv.index("--dcv-host") + 1] = "bad host/<x>"
    assert "not a valid host name" in problems_for(argv)


def test_defaults(tmp_path):
    config = load_config(tailnet_args(tmp_path), {})
    assert (config.dcv_port, config.dcv_session, config.port) == (443, "console", 443)
    assert config.resolve_cache_seconds == 60 and config.session_hours == 12
    assert config.dcv_check is True and config.dns_enabled is False


def test_normalise_origin():
    assert normalise_origin("https://Start.Example.com:443/x") == "https://start.example.com"
    assert normalise_origin("https://start.example.com:8443") == "https://start.example.com:8443"
    assert normalise_origin("null") is None
    assert normalise_origin("ftp://x") is None


def saml_args(tmp_path, tls_files, *extra):
    cert, key = tls_files
    metadata = tmp_path / "idp-metadata.xml"
    metadata.write_text("<md/>")
    return ["--mode", "saml", "--region", "us-east-1", "--tag-key", "k", "--tag-value", "v",
            "--dcv-host", "desktop.example.com", "--public-origin", "https://start.example.com",
            "--saml-idp-metadata-file", str(metadata), "--tls-cert", cert, "--tls-key", key,
            "--event-log", str(tmp_path / "events.jsonl"), *extra]


def test_saml_mode_valid(tmp_path, tls_files, monkeypatch):
    monkeypatch.setattr("dcv_start_page.config.shutil.which", lambda name: "/usr/bin/xmlsec1")
    config = load_config(saml_args(tmp_path, tls_files, "--saml-allowed-users", "rod,bob"), {})
    assert config.mode == "saml"
    assert config.saml_allowed_users == "rod,bob"
    assert config.saml_xmlsec_binary == "xmlsec1"


def test_saml_mode_from_environment(tmp_path, tls_files, monkeypatch):
    monkeypatch.setattr("dcv_start_page.config.shutil.which", lambda name: "/usr/bin/xmlsec1")
    cert, key = tls_files
    environ = {
        "DCVSP_MODE": "saml", "DCVSP_REGION": "us-east-1", "DCVSP_TAG_KEY": "k",
        "DCVSP_TAG_VALUE": "v", "DCVSP_DCV_HOST": "desktop.example.com",
        "DCVSP_PUBLIC_ORIGIN": "https://start.example.com",
        "DCVSP_SAML_IDP_METADATA_URL": "https://portal.sso.us-east-1.amazonaws.com/saml/metadata/x",
        "DCVSP_SAML_ALLOWED_USERS": "rod@example.com",
        "DCVSP_TLS_CERT": cert, "DCVSP_TLS_KEY": key,
        "DCVSP_EVENT_LOG": str(tmp_path / "events.jsonl"),
    }
    config = load_config([], environ)
    assert config.saml_idp_metadata_url.startswith("https://portal.sso.")
    assert config.saml_allowed_users == "rod@example.com"


def test_saml_mode_needs_tls_origin_and_one_metadata_source(tmp_path, tls_files, monkeypatch):
    monkeypatch.setattr("dcv_start_page.config.shutil.which", lambda name: "/usr/bin/xmlsec1")
    argv = saml_args(tmp_path, tls_files)
    without_tls = [item for index, item in enumerate(argv)
                   if item not in ("--tls-cert", "--tls-key")
                   and argv[index - 1] not in ("--tls-cert", "--tls-key")]
    assert "saml mode requires TLS" in problems_for(without_tls)
    assert "not allowed in saml mode" in problems_for(argv + ["--allow-plain-http"])
    index = argv.index("--public-origin")
    assert "saml mode requires --public-origin" in problems_for(argv[:index] + argv[index + 2:])
    http_origin = argv[:index + 1] + ["http://start.example.com"] + argv[index + 2:]
    assert "must use https in saml mode" in problems_for(http_origin)
    both = argv + ["--saml-idp-metadata-url", "https://idp.example.com/md"]
    assert "exactly one of" in problems_for(both)
    index = argv.index("--saml-idp-metadata-file")
    neither = argv[:index] + argv[index + 2:]
    assert "exactly one of" in problems_for(neither)
    insecure = neither + ["--saml-idp-metadata-url", "http://idp.example.com/md"]
    assert "must be an https URL" in problems_for(insecure)
    missing = neither + ["--saml-idp-metadata-file", str(tmp_path / "nope.xml")]
    assert "file not found" in problems_for(missing)
    assert "not a user" in problems_for(argv + ["--saml-allowed-users", "rod, bad user"])
    assert "--password-param" not in problems_for(argv + ["--allow-plain-http"])


def test_saml_mode_needs_xmlsec1(tmp_path, tls_files):
    argv = saml_args(tmp_path, tls_files, "--saml-xmlsec-binary", "no-such-xmlsec1-binary")
    assert "--saml-xmlsec-binary not found" in problems_for(argv)
