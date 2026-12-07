"""HTTP(S) listener: one thread per request, TLS 1.2 or later, no default access log."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dcv_start_page.app import MAX_BODY_BYTES, App, Request, Response

REQUEST_TIMEOUT = 30.0


def make_tls_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_path, key_path)
    return context


class Handler(BaseHTTPRequestHandler):
    server_version = "dcv-start-page"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_TIMEOUT

    def setup(self) -> None:
        super().setup()
        if isinstance(self.connection, ssl.SSLSocket):
            # The handshake runs here, in the request thread, not in the accept loop.
            self.connection.do_handshake()

    def version_string(self) -> str:
        """The Server header names the product and no version."""
        return self.server_version

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """The event log replaces the default access log."""

    def send_error(self, code: int, message: str | None = None,
                   explain: str | None = None) -> None:
        """Protocol errors (bad request line, oversized headers) get a plain no-store reply."""
        self.close_connection = True
        # Never answer in HTTP/0.9 form (no status line, no headers).
        self.request_version = "HTTP/1.0"
        try:
            self._respond(Response(code, b"Request refused.\n", "text/plain; charset=utf-8",
                                   [("Cache-Control", "no-store"), ("Connection", "close")]))
        except OSError:
            pass

    def _respond(self, response: Response) -> None:
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        for name, value in response.headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response.body)

    def _handle(self) -> None:
        app: App = self.server.app  # type: ignore[attr-defined]
        length_text = self.headers.get("Content-Length") or "0"
        try:
            length = int(length_text)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._respond(Response(400, b"Bad request.\n", "text/plain; charset=utf-8",
                                   [("Cache-Control", "no-store")]))
            return
        body = self.rfile.read(length) if length else b""
        request = Request(
            method=self.command,
            path=self.path,
            headers=self.headers,
            peer=str(self.client_address[0]),
            body=body,
            tls=self.server.tls_enabled,  # type: ignore[attr-defined]
        )
        self._respond(app.handle(request))

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_OPTIONS = _handle


class StartPageServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: str, port: int, app: App,
                 tls_context: ssl.SSLContext | None) -> None:
        self.address_family = (
            socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
        )
        self.app = app
        self.tls_enabled = tls_context is not None
        super().__init__((address, port), Handler)
        if tls_context is not None:
            self.socket = tls_context.wrap_socket(
                self.socket, server_side=True, do_handshake_on_connect=False
            )

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        """Failed handshakes and dropped clients are routine; do not print tracebacks."""
