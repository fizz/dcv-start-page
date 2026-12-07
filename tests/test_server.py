"""Socket-level tests on 127.0.0.1: thread-per-request server, headers, TLS, startup refusals."""

import http.client
import json
import shutil
import ssl
import subprocess
import threading

import pytest
from conftest import build_harness

from dcv_start_page import cli
from dcv_start_page.readiness import tls_probe
from dcv_start_page.server import StartPageServer, make_tls_context


def serve(app, tls_context=None):
    server = StartPageServer("127.0.0.1", 0, app, tls_context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_plain_http_round_trip(tmp_path):
    harness = build_harness(tmp_path, state="running")
    server = serve(harness.app)
    try:
        port = server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/api/status")
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["state"] == "running"
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("Server") == "dcv-start-page"
        connection.request("GET", "/missing")
        response = connection.getresponse()
        response.read()
        assert response.status == 404
    finally:
        server.shutdown()
        server.server_close()


def test_oversized_body_is_rejected(tmp_path):
    harness = build_harness(tmp_path)
    server = serve(harness.app)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request("POST", "/api/start", body=b"x" * 10000)
        assert connection.getresponse().status == 400
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def self_signed(tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is not installed")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    openssl_config = tmp_path / "openssl.cnf"
    openssl_config.write_text("[req]\ndistinguished_name = dn\n[dn]\n")
    completed = subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(cert), "-days", "1", "-subj", "/CN=localhost",
         "-config", str(openssl_config)],
        check=False, capture_output=True, timeout=60,
    )
    if completed.returncode != 0:
        pytest.skip(f"openssl could not make a test certificate: {completed.stderr[:200]!r}")
    return str(cert), str(key)


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
def test_tls_listener_and_probe(tmp_path, self_signed):
    harness = build_harness(tmp_path, state="stopped")
    server = serve(harness.app, make_tls_context(*self_signed))
    try:
        port = server.server_address[1]
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
        connection.request("GET", "/")
        response = connection.getresponse()
        assert response.status == 200
        assert b"Stopped" in response.read()
        assert response.getheader("Strict-Transport-Security")
        assert tls_probe("127.0.0.1", port, 2.0) is True
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.check_hostname = False
        old.verify_mode = ssl.CERT_NONE
        old.minimum_version = ssl.TLSVersion.TLSv1
        old.maximum_version = ssl.TLSVersion.TLSv1_1
        with pytest.raises((ssl.SSLError, OSError)):
            legacy = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=old)
            legacy.request("GET", "/")
            legacy.getresponse()
    finally:
        server.shutdown()
        server.server_close()


def test_tailnet_refuses_to_start_when_mesh_address_is_outside_the_range(tmp_path, capsys,
                                                                         monkeypatch):
    from fakes import FakeMeshRunner

    from dcv_start_page import tailnet

    runner = FakeMeshRunner()
    runner.self_ip = "192.168.1.10"
    monkeypatch.setattr(tailnet.subprocess, "run", runner)
    code = cli.main(["--mode", "tailnet", "--region", "us-east-1", "--tag-key", "k",
                     "--tag-value", "v", "--dcv-host", "desktop.example.com",
                     "--allow-plain-http", "--event-log", str(tmp_path / "e.jsonl")])
    assert code == 1
    assert "not in the mesh range" in capsys.readouterr().err


def test_password_mode_refuses_to_start_when_ssm_is_unreadable(tmp_path, capsys, monkeypatch,
                                                               self_signed):
    import boto3
    from fakes import FakeSSM

    class FakeSession:
        def __init__(self, **kwargs):
            pass

        def client(self, name, **kwargs):
            if name == "ssm":
                return FakeSSM({})
            return object()

    monkeypatch.setattr(boto3.session, "Session", FakeSession)
    cert, key = self_signed
    code = cli.main(["--mode", "password", "--region", "us-east-1", "--tag-key", "k",
                     "--tag-value", "v", "--dcv-host", "desktop.example.com",
                     "--bind", "127.0.0.1", "--port", "1",
                     "--password-param", "/dcv-start-page/password",
                     "--public-origin", "https://start.example.com",
                     "--tls-cert", cert, "--tls-key", key,
                     "--event-log", str(tmp_path / "e.jsonl")])
    error = capsys.readouterr().err
    assert code == 1
    assert "cannot read SSM parameter /dcv-start-page/password" in error


def test_malformed_request_gets_a_no_store_reply(tmp_path):
    import socket

    harness = build_harness(tmp_path)
    server = serve(harness.app)
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5) as raw:
            raw.sendall(b"NONSENSE\r\n\r\n")
            reply = raw.recv(4096).decode("latin-1")
        assert reply.startswith("HTTP/1.")
        assert " 400 " in reply.splitlines()[0]
        assert "Cache-Control: no-store" in reply
    finally:
        server.shutdown()
        server.server_close()
