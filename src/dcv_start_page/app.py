"""Request handling, independent of the socket layer so that it can be tested directly."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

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
from dcv_start_page.config import INSTANCE_ID_PATTERN, Config
from dcv_start_page.ec2 import Desktop, InstanceView, ResolveError
from dcv_start_page.events import EventLog, Throttle, parse_utc_iso
from dcv_start_page.pages import (
    READ_FAILURE_TEXT,
    ConnectInfo,
    DesktopModel,
    PageModel,
    Viewer,
    human_age,
    page_state,
    render_login_page,
    render_message_page,
    render_signed_in_page,
    render_status_page,
)
from dcv_start_page.readiness import Readiness, ReadinessChecker
from dcv_start_page.saml import (
    ACS_PATH,
    METADATA_PATH,
    REQUEST_COOKIE_NAME,
    RequestCookieCodec,
    SamlError,
    SamlProvider,
    SamlSession,
    SamlSessionCodec,
    clear_request_cookie_header,
)
from dcv_start_page.tailnet import MeshClient

MAX_BODY_BYTES = 8192
# A SAML Response with a certificate and attributes is larger than any other form.
MAX_SAML_BODY_BYTES = 256 * 1024
SESSION_MODES = ("password", "saml")
BASE_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


def page_csp(nonce: str) -> str:
    return (
        f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
        "base-uri 'none'"
    )
ERROR_TEXT_LIMIT = 300
NO_MATCH_TEXT = ("No desktop matches this page's setting. "
                 "Tell the person who looks after the desktop.")


@dataclass(frozen=True)
class Entry:
    """One desktop as the page sees it."""

    view: InstanceView
    readiness: Readiness
    connect: ConnectInfo | None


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
    session: Session | SamlSession | None = None


@dataclass
class PasswordAuth:
    password: SecretSource
    codec: SessionCodec
    limiter: RateLimiter


@dataclass
class SamlAuth:
    provider: SamlProvider
    codec: SamlSessionCodec
    requests: RequestCookieCodec
    allowed_users: frozenset[str] = frozenset()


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
        saml_auth: SamlAuth | None = None,
    ) -> None:
        if config.mode == "tailnet" and mesh is None:
            raise ValueError("tailnet mode needs a mesh client")
        if config.mode == "password" and password_auth is None:
            raise ValueError("password mode needs password auth")
        if config.mode == "saml" and saml_auth is None:
            raise ValueError("saml mode needs saml auth")
        self.config = config
        self.desktop = desktop
        self.readiness = readiness
        self.events = events
        self.mesh = mesh
        self.password_auth = password_auth
        self.saml_auth = saml_auth
        self.clock = clock
        self.error_throttle = Throttle(60.0)

    # ----- helpers -------------------------------------------------------------------

    @property
    def password_mode(self) -> bool:
        return self.config.mode == "password"

    @property
    def saml_mode(self) -> bool:
        return self.config.mode == "saml"

    @property
    def session_mode(self) -> bool:
        """Password and SAML modes: a signed session cookie identifies the caller."""
        return self.config.mode in SESSION_MODES

    def body_limit(self, path: str) -> int:
        if self.saml_mode and path.split("?", 1)[0] == ACS_PATH:
            return MAX_SAML_BODY_BYTES
        return MAX_BODY_BYTES

    def _source(self, request: Request) -> str:
        if self.session_mode:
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

    def _session(self, request: Request) -> Session | SamlSession | None:
        cookie = read_cookie(request.headers.get("Cookie"))
        if self.saml_auth is not None:
            return self.saml_auth.codec.verify(cookie)
        if self.password_auth is None:
            return None
        return self.password_auth.codec.verify(cookie)

    def identify(self, request: Request) -> Caller:
        source = self._source(request)
        if self.saml_mode:
            session = self._session(request)
            if not isinstance(session, SamlSession):
                return Caller(False, source=source)
            return Caller(True, identity=session.identity, label=session.user,
                          display_name=session.display_name, source=source, session=session)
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

    def connect_for(self, view: InstanceView, alone: bool) -> ConnectInfo | None:
        """The desktop's own host tag, else the configured host when it is the only one."""
        host = view.dcv_host or (self.config.dcv_host if alone else "")
        if not host:
            return None
        return ConnectInfo(host=host, port=self.config.dcv_port,
                           session=self.config.dcv_session, web_path=self.config.dcv_web_path)

    def read(self) -> tuple[list[Entry], str]:
        """Read every desktop. On failure: ([], a message for the page), plus an event."""
        try:
            views = self.desktop.views()
        except ResolveError as error:
            if self.error_throttle.allow("resolve:" + str(error)):
                self.events.write("state_read_failed", target=self.config.target_label,
                                  count=error.count, ids=error.ids,
                                  error=str(error)[:ERROR_TEXT_LIMIT])
            return [], NO_MATCH_TEXT if error.count == 0 else READ_FAILURE_TEXT
        except Exception as error:  # noqa: BLE001 - fail closed
            if self.error_throttle.allow("read:" + type(error).__name__):
                self.events.write("state_read_failed", target=self.config.target_label,
                                  error=str(error)[:ERROR_TEXT_LIMIT])
            return [], READ_FAILURE_TEXT
        alone = len(views) == 1
        entries = []
        for view in views:
            connect = self.connect_for(view, alone)
            try:
                readiness = self.readiness.evaluate(view, connect.host if connect else "")
            except Exception:  # noqa: BLE001 - fail closed
                readiness = Readiness(False, "Readiness cannot be decided at the moment.")
            entries.append(Entry(view, readiness, connect))
        return entries, ""

    @staticmethod
    def _requested_id(request: Request) -> str | None:
        """The instance_id a request names: query string for GET, form body for POST."""
        if request.method.upper() == "POST":
            if len(request.body) > MAX_BODY_BYTES:
                return None
            source = request.body.decode("utf-8", "replace")
        else:
            source = urlsplit(request.path).query
        values = parse_qs(source, max_num_fields=10).get("instance_id") or []
        return values[0] if values else None

    @staticmethod
    def _pick(entries: list[Entry], wanted: str | None) -> Entry | None:
        """The entry a request means: the named one, or the only one when none is named."""
        if wanted is None:
            return entries[0] if len(entries) == 1 else None
        for entry in entries:
            if entry.view.instance_id == wanted:
                return entry
        return None

    def _last_start_text(self, instance_id: str) -> str:
        record = self.events.last_event("started", instance_id=instance_id)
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
        if self.saml_mode:
            if path == "/login" and method == "GET":
                return self.saml_login(request)
            if path == ACS_PATH and method == "POST":
                return self.saml_acs(request)
            if path == METADATA_PATH and method == "GET":
                return self.saml_metadata(request)
            if path == "/logout" and method == "POST":
                return self.logout(request)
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
        if self.session_mode and not caller.identified:
            return self._redirect("/login")
        entries, failure = self.read()
        desktops = []
        for entry in entries:
            view = entry.view
            state = page_state(view.state, view.start_failed, entry.readiness.ready,
                               has_host=entry.connect is not None)
            desktops.append(DesktopModel(
                instance_id=view.instance_id,
                label=view.label,
                page_state=state,
                ec2_state=view.state,
                ready=entry.readiness.ready,
                message=entry.readiness.message,
                connect=entry.connect,
                last_start_text=(self._last_start_text(view.instance_id)
                                 if state == "pending" else ""),
            ))
        viewer = Viewer(
            mode=self.config.mode,
            identified=caller.identified,
            name=caller.display_name or caller.identity,
            label=caller.label,
            address=caller.source,
        )
        model = PageModel(title=self.config.title, idle_text=self.config.idle_text,
                          viewer=viewer, desktops=tuple(desktops), failure=failure)
        nonce = secrets.token_urlsafe(16)
        status = 500 if not desktops or any(d.page_state == "unknown" for d in desktops) \
            else 200
        return self._html(status, render_status_page(model, nonce), nonce=nonce)

    @staticmethod
    def _desktop_document(entry: Entry) -> dict:
        return {"instance_id": entry.view.instance_id, "name": entry.view.name,
                "state": entry.view.state, "reason": entry.view.reason,
                "ready": entry.readiness.ready, "message": entry.readiness.message}

    def status_json(self, request: Request) -> Response:
        if self.session_mode and self._session(request) is None:
            return self._json(401, {"error": "sign-in required"})
        entries, failure = self.read()
        if not entries:
            return self._json(200, {"state": "unknown", "reason": "", "ready": False,
                                    "message": failure, "signature": "unknown",
                                    "desktops": []})
        signature = ";".join(
            f"{e.view.instance_id}:{e.view.state}:{'true' if e.readiness.ready else 'false'}"
            for e in entries)
        document: dict = {"signature": signature,
                          "desktops": [self._desktop_document(e) for e in entries]}
        chosen = self._pick(entries, self._requested_id(request))
        if chosen is not None:
            # One desktop: the 1.0 fields stay at the top level.
            document.update({key: value for key, value in self._desktop_document(chosen).items()
                             if key in ("state", "reason", "ready", "message")})
        return self._json(200, document)

    def connection_file(self, request: Request) -> Response:
        if self.session_mode and self._session(request) is None:
            return self._redirect("/login")
        entries, _ = self.read()
        entry = self._pick(entries, self._requested_id(request))
        if entry is None or entry.connect is None or not entry.readiness.ready:
            return self._text(
                503, "The desktop is not ready for a connection yet. "
                     "Open the start page, wait until it says ready, then try again.\n")
        filename = f"{entry.connect.host}.dcv"
        return Response(200, entry.connect.connection_file().encode("utf-8"),
                        "application/x-dcv",
                        [("Content-Disposition", f"attachment; filename=\"{filename}\"")])

    def start(self, request: Request) -> Response:
        caller = self.identify(request)
        if self.session_mode and not caller.identified:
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
        wanted = self._requested_id(request)
        if wanted is not None and not INSTANCE_ID_PATTERN.match(wanted):
            self.events.write("refused", reason="bad_instance_id", identity=caller.identity,
                              source=caller.source)
            return self._message(400, "Refused", "That is not a desktop. Nothing was started.")
        entries, failure = self.read()
        if not entries:
            return self._message(500, "Unknown", f"{failure} Nothing was started.")
        entry = self._pick(entries, wanted)
        if entry is None:
            # Either an id outside the tagged set, or no id when there are several.
            self.events.write("refused", reason="not_a_target", requested=wanted,
                              identity=caller.identity, source=caller.source)
            return self._message(403, "Refused",
                                 "This page does not look after that desktop. "
                                 "Nothing was started.")
        view = entry.view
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
        if self.saml_mode:
            # Going to /login would sign straight back in through the identity provider.
            response = self._message(200, "Signed out",
                                     "You are signed out of this page. Your identity provider "
                                     "session is unchanged.")
            response.headers.append(("Set-Cookie", SessionCodec.clear_cookie_header()))
            return response
        return self._redirect("/login", [("Set-Cookie", SessionCodec.clear_cookie_header())])

    # ----- saml mode ---------------------------------------------------------------------

    def saml_login(self, request: Request) -> Response:
        """SP-initiated sign-in: a new AuthnRequest, sent with the HTTP-Redirect binding."""
        if self._session(request) is not None:
            return self._redirect("/")
        auth = self.saml_auth
        assert auth is not None
        start = auth.provider.begin()
        cookie = auth.requests.set_cookie_header(auth.requests.issue(start.request_id))
        return self._redirect(start.location, [("Set-Cookie", cookie)])

    def saml_metadata(self, request: Request) -> Response:
        auth = self.saml_auth
        assert auth is not None
        return Response(200, auth.provider.sp_metadata().encode("utf-8"),
                        "application/samlmetadata+xml",
                        [("Content-Disposition",
                          "inline; filename=\"dcv-start-page-metadata.xml\"")])

    def saml_acs(self, request: Request) -> Response:
        """The identity provider's HTTP-POST Response.

        No Origin check: the POST is cross-site by design. The signature, InResponseTo and
        the request cookie take its place.
        """
        auth = self.saml_auth
        assert auth is not None
        source = self._source(request)
        clear = ("Set-Cookie", clear_request_cookie_header())
        if len(request.body) > MAX_SAML_BODY_BYTES:
            return self._text(400, "Request too large.\n")
        form = parse_qs(request.body.decode("utf-8", "replace"), max_num_fields=10)
        saml_response = (form.get("SAMLResponse") or [""])[0]
        request_cookie = read_cookie(request.headers.get("Cookie"), REQUEST_COOKIE_NAME)
        try:
            if not saml_response:
                raise SamlError("no_response")
            if not request_cookie:
                raise SamlError("no_request", "the browser has no pending sign-in")
            pending = auth.requests.verify(request_cookie)
            if pending is None:
                raise SamlError("unknown_request", "the sign-in request is not genuine or expired")
            identity = auth.provider.consume(saml_response, pending[0], pending[1])
        except SamlError as error:
            self.events.write("signin_failed", source=source, reason=error.reason,
                              error=error.detail[:ERROR_TEXT_LIMIT] or None)
            response = self._message(403, "Sign-in refused",
                                     "The sign-in could not be accepted. Open this page again "
                                     "to sign in once more.")
            response.headers.append(clear)
            return response
        if auth.allowed_users and not ({identity.user.lower(), identity.email.lower()}
                                       & auth.allowed_users):
            self.events.write("refused", reason="not_allowed", user=identity.user,
                              email=identity.email or None, source=source)
            response = self._message(403, "Refused",
                                     "You are signed in, but this page does not let you start "
                                     "the desktop. Ask the person who looks after it.")
            response.headers.append(clear)
            return response
        display_name = identity.name or identity.email
        cookie_value, session = auth.codec.issue(identity.user, display_name,
                                                 identity.session_not_on_or_after)
        self.events.write("signin_succeeded", source=source, session=session.short_id,
                          user=identity.user, display_name=session.display_name or None)
        # A 200 page, not a 303: a browser does not send a SameSite=Strict cookie on a
        # redirect that a cross-site POST started, so "/" would not see the session. The
        # page's own refresh is a same-site navigation.
        nonce = secrets.token_urlsafe(16)
        max_age = max(1, session.expires - int(self.clock()))
        return self._html(200, render_signed_in_page(self.config.title, nonce),
                          [("Set-Cookie", auth.codec.set_cookie_header(cookie_value, max_age)),
                           clear], nonce=nonce)
