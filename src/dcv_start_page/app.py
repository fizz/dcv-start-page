"""Request handling, independent of the socket layer so that it can be tested directly."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from dcv_start_page.auth import (
    RateLimiter,
    SecretSource,
    Session,
    SessionCodec,
    client_address,
    origin_allowed,
    password_matches,
    read_cookie,
)
from dcv_start_page.config import Config
from dcv_start_page.ec2 import Desktop, InstanceView, ResolveError
from dcv_start_page.events import EventLog, Throttle, parse_utc_iso
from dcv_start_page.pages import (
    ConnectInfo,
    PageModel,
    Viewer,
    human_age,
    page_state,
    render_login_page,
    render_message_page,
    render_status_page,
)
from dcv_start_page.readiness import Readiness, ReadinessChecker
from dcv_start_page.tailnet import MeshClient

MAX_BODY_BYTES = 8192
BASE_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


def page_csp(nonce: str) -> str:
    return (
        f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
        "base-uri 'none'"
    )
ERROR_TEXT_LIMIT = 300


@dataclass
class Request:
    method: str
    path: str
    headers: Mapping[str, str]
    peer: str
    body: bytes = b""
    tls: bool = True


@dataclass
class Response:
    status: int
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class Caller:
    identified: bool
    identity: str = ""
    label: str = ""
    display_name: str = ""
    source: str = ""
    session: Session | None = None


@dataclass
class PasswordAuth:
    password: SecretSource
    codec: SessionCodec
    limiter: RateLimiter


class App:
    def __init__(
        self,
        config: Config,
        desktop: Desktop,
        readiness: ReadinessChecker,
        events: EventLog,
        mesh: MeshClient | None = None,
        password_auth: PasswordAuth | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if config.mode == "tailnet" and mesh is None:
            raise ValueError("tailnet mode needs a mesh client")
        if config.mode == "password" and password_auth is None:
            raise ValueError("password mode needs password auth")
        self.config = config
        self.desktop = desktop
        self.readiness = readiness
        self.events = events
        self.mesh = mesh
        self.password_auth = password_auth
        self.clock = clock
        self.error_throttle = Throttle(60.0)
        self.connect = ConnectInfo(
            host=config.dcv_host or "",
            port=config.dcv_port,
            session=config.dcv_session,
            web_path=config.dcv_web_path,
        )

    # ----- helpers -------------------------------------------------------------------

    @property
    def password_mode(self) -> bool:
        return self.config.mode == "password"

    def _source(self, request: Request) -> str:
        if self.password_mode:
            return client_address(request.peer, request.headers, self.config.trusted_proxy)
        return request.peer

    def _html(self, status: int, text: str, headers: list[tuple[str, str]] | None = None,
              nonce: str = "") -> Response:
        response = Response(status, text.encode("utf-8"), headers=list(headers or []))
        if nonce:
            response.headers.append(("Content-Security-Policy", page_csp(nonce)))
        return response

    def _redirect(self, location: str, headers: list[tuple[str, str]] | None = None) -> Response:
        return Response(303, b"", "text/plain; charset=utf-8",
                        [("Location", location), *(headers or [])])

    def _json(self, status: int, document: dict) -> Response:
        return Response(status, json.dumps(document).encode("utf-8"),
                        "application/json")

    def _text(self, status: int, text: str) -> Response:
        return Response(status, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _message(self, status: int, heading: str, message: str) -> Response:
        nonce = secrets.token_urlsafe(16)
        return self._html(status, render_message_page(self.config.title, heading, message, nonce),
                          nonce=nonce)

    def _session(self, request: Request) -> Session | None:
        if self.password_auth is None:
            return None
        return self.password_auth.codec.verify(read_cookie(request.headers.get("Cookie")))

    def identify(self, request: Request) -> Caller:
        source = self._source(request)
        if self.password_mode:
            session = self._session(request)
            if session is None:
                return Caller(False, source=source)
            return Caller(True, identity=session.identity, label=f"session {session.short_id}",
                          display_name=session.display_name, source=source, session=session)
        identity = self.mesh.whois(request.peer) if self.mesh else None
        if identity is None:
            return Caller(False, source=source)
        return Caller(True, identity=identity.user, label=identity.node, source=source)

    def _expected_origin(self, request: Request) -> str | None:
        if self.config.public_origin:
            return self.config.public_origin
        host = request.headers.get("Host")
        if not host:
            return None
        scheme = "https" if request.tls else "http"
        return f"{scheme}://{host}"

    def read(self) -> tuple[InstanceView | None, Readiness]:
        """Read EC2 state and readiness. On failure: (None, not ready), plus an event."""
        try:
            view = self.desktop.view()
        except ResolveError as error:
            if self.error_throttle.allow("resolve:" + str(error)):
                self.events.write("state_read_failed", target=self.config.target_label,
                                  count=error.count, ids=error.ids,
                                  error=str(error)[:ERROR_TEXT_LIMIT])
            return None, Readiness(False, "The desktop's state cannot be read.")
        except Exception as error:  # noqa: BLE001 - fail closed
            if self.error_throttle.allow("read:" + type(error).__name__):
                self.events.write("state_read_failed", target=self.config.target_label,
                                  error=str(error)[:ERROR_TEXT_LIMIT])
            return None, Readiness(False, "The desktop's state cannot be read.")
        try:
            readiness = self.readiness.evaluate(view)
        except Exception:  # noqa: BLE001 - fail closed
            readiness = Readiness(False, "Readiness cannot be decided at the moment.")
        return view, readiness

    def _last_start_text(self) -> str:
        record = self.events.last_event("started")
        if not record:
            return ""
        started_at = parse_utc_iso(str(record.get("ts", "")))
        who = str(record.get("display_name") or record.get("identity") or "someone")
        label = str(record.get("node") or "")
        label_text = f" ({label})" if label else ""
        if started_at is None:
            return f"Last started by {who}{label_text}."
        return f"Started by {who}{label_text} {human_age(self.clock() - started_at)}."

    # ----- dispatch --------------------------------------------------------------------

    def handle(self, request: Request) -> Response:
        try:
            response = self._dispatch(request)
        except Exception as error:  # noqa: BLE001 - never leak details to the user
            self.events.write("internal_error", path=request.path[:200],
                              error=type(error).__name__)
            response = self._message(500, "Error", "Something went wrong. Try again.")
        names = {name.lower() for name, _ in response.headers}
        if "content-security-policy" not in names:
            response.headers.append(("Content-Security-Policy", BASE_CSP))
        response.headers.extend([
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "same-origin"),
        ])
        if request.tls:
            response.headers.append(("Strict-Transport-Security", "max-age=31536000"))
        return response

    def _dispatch(self, request: Request) -> Response:
        path = request.path.split("?", 1)[0]
        method = request.method.upper()
        if self.password_mode:
            if path == "/login" and method == "GET":
                return self.login_form(request)
            if path == "/login" and method == "POST":
                return self.login(request)
            if path == "/logout" and method == "POST":
                return self.logout(request)
        if path == "/" and method == "GET":
            return self.status_page(request)
        if path == "/api/status" and method == "GET":
            return self.status_json(request)
        if path == "/api/start" and method == "POST":
            return self.start(request)
        if path == "/connection-file" and method == "GET":
            return self.connection_file(request)
        return self._text(404, "Not found.\n")

    # ----- routes ----------------------------------------------------------------------

    def status_page(self, request: Request) -> Response:
        caller = self.identify(request)
        if self.password_mode and not caller.identified:
            return self._redirect("/login")
        view, readiness = self.read()
        if view is None:
            state = "unknown"
            ec2_state = "unknown"
        else:
            state = page_state(view.state, view.start_failed, readiness.ready)
            ec2_state = view.state
        viewer = Viewer(
            mode=self.config.mode,
            identified=caller.identified,
            name=caller.display_name or caller.identity,
            label=caller.label,
            address=caller.source,
        )
        model = PageModel(
            title=self.config.title,
            idle_text=self.config.idle_text,
            page_state=state,
            ec2_state=ec2_state,
            ready=readiness.ready,
            message=readiness.message,
            viewer=viewer,
            connect=self.connect,
            last_start_text=self._last_start_text() if state == "pending" else "",
        )
        nonce = secrets.token_urlsafe(16)
        status = 500 if state == "unknown" else 200
        return self._html(status, render_status_page(model, nonce), nonce=nonce)

    def status_json(self, request: Request) -> Response:
        if self.password_mode and self._session(request) is None:
            return self._json(401, {"error": "sign-in required"})
        view, readiness = self.read()
        if view is None:
            return self._json(200, {"state": "unknown", "reason": "", "ready": False,
                                    "message": readiness.message})
        return self._json(200, {"state": view.state, "reason": view.reason,
                                "ready": readiness.ready, "message": readiness.message})

    def connection_file(self, request: Request) -> Response:
        if self.password_mode and self._session(request) is None:
            return self._redirect("/login")
        view, readiness = self.read()
        if view is None or not readiness.ready:
            return self._text(
                503, "The desktop is not ready for a connection yet. "
                     "Open the start page, wait until it says ready, then try again.\n")
        filename = f"{self.connect.host}.dcv"
        return Response(200, self.connect.connection_file().encode("utf-8"),
                        "application/x-dcv",
                        [("Content-Disposition", f"attachment; filename=\"{filename}\"")])

    def start(self, request: Request) -> Response:
        caller = self.identify(request)
        if self.password_mode and not caller.identified:
            return self._redirect("/login")
        if not origin_allowed(request.headers, self._expected_origin(request)):
            self.events.write("refused", reason="origin", identity=caller.identity,
                              source=caller.source)
            return self._message(403, "Refused",
                                 "The request did not come from this page. Nothing was started.")
        if not caller.identified:
            self.events.write("refused", reason="unidentified", source=caller.source)
            return self._message(
                403, "Refused",
                "Your address is not recognised on the private network, so nothing was "
                "started.")
        view, _ = self.read()
        if view is None:
            nonce = secrets.token_urlsafe(16)
            return self._html(500, render_message_page(
                self.config.title, "Unknown",
                "The desktop's state cannot be read, so nothing was started.", nonce),
                nonce=nonce)
        fields = {
            "identity": caller.identity,
            "display_name": caller.display_name or None,
            "node": caller.label,
            "source": caller.source,
            "instance_id": view.instance_id,
        }
        if view.state != "stopped":
            self.events.write("no_action", state_seen=view.state, **fields)
            return self._redirect("/")
        try:
            new_state = self.desktop.start(view.instance_id)
        except Exception as error:  # noqa: BLE001 - generic text to users, detail to the log
            self.events.write("start_failed", error=str(error)[:ERROR_TEXT_LIMIT], **fields)
            return self._message(500, "Start refused",
                                 "AWS refused to start the desktop. Nothing changed. "
                                 "Try again in a minute; if it keeps failing, tell the person "
                                 "who looks after the desktop.")
        self.events.write("started", ec2_state=new_state, **fields)
        return self._redirect("/")

    # ----- password mode ----------------------------------------------------------------

    def login_form(self, request: Request) -> Response:
        if self._session(request) is not None:
            return self._redirect("/")
        nonce = secrets.token_urlsafe(16)
        return self._html(200, render_login_page(self.config.title, nonce), nonce=nonce)

    def login(self, request: Request) -> Response:
        auth = self.password_auth
        assert auth is not None
        source = self._source(request)
        if not origin_allowed(request.headers, self.config.public_origin):
            self.events.write("refused", reason="origin", route="login", source=source)
            return self._message(403, "Refused", "The request did not come from this page.")
        wait_seconds = auth.limiter.retry_after(source)
        if wait_seconds:
            self.events.write("rate_limited", source=source, retry_after=wait_seconds)
            minutes = max(1, (wait_seconds + 59) // 60)
            response = self._message(429, "Too many attempts",
                                     f"Too many failed sign-ins. Try again in about "
                                     f"{minutes} minutes.")
            response.headers.append(("Retry-After", str(wait_seconds)))
            return response
        if len(request.body) > MAX_BODY_BYTES:
            return self._text(400, "Request too large.\n")
        form = parse_qs(request.body.decode("utf-8", "replace"), keep_blank_values=True,
                        max_num_fields=10)
        candidate = (form.get("password") or [""])[0]
        display_name = (form.get("name") or [""])[0]
        if not candidate or not password_matches(candidate, auth.password.get()):
            auth.limiter.record_failure(source)
            self.events.write("signin_failed", source=source)
            nonce = secrets.token_urlsafe(16)
            return self._html(401, render_login_page(self.config.title, nonce,
                                                     error="That password is not right."),
                              nonce=nonce)
        cookie_value, session = auth.codec.issue(display_name)
        self.events.write("signin_succeeded", source=source, session=session.short_id,
                          display_name=session.display_name or None)
        return self._redirect("/", [("Set-Cookie", auth.codec.set_cookie_header(cookie_value))])

    def logout(self, request: Request) -> Response:
        if not origin_allowed(request.headers, self.config.public_origin):
            self.events.write("refused", reason="origin", route="logout",
                              source=self._source(request))
            return self._message(403, "Refused", "The request did not come from this page.")
        return self._redirect("/login", [("Set-Cookie", SessionCodec.clear_cookie_header())])
