"""SAML mode: sign-in through a SAML 2.0 identity provider such as AWS IAM Identity Center.

The page is the service provider. It sends an AuthnRequest with the HTTP-Redirect binding
and receives the Response with the HTTP-POST binding. pysaml2 checks the XML signature
(with the xmlsec1 program), the audience, the destination and recipient, the time limits
and InResponseTo. This module adds the request store, the replay cache, the identity
extraction and the signed cookies. This module adds its own structural checks too: exactly
one assertion, as a direct child of the Response; SHA-256 or stronger signatures only; and
InResponseTo and Recipient in every subject confirmation.
"""

from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import hmac
import logging
import secrets
import shutil
import threading
import time
import urllib.request
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from defusedxml import ElementTree

from dcv_start_page.auth import (
    COOKIE_NAME,
    MAX_COOKIE_LENGTH,
    MIN_SIGNING_KEY_BYTES,
    SecretError,
    clean_display_name,
)

ACS_PATH = "/saml/acs"
METADATA_PATH = "/saml/metadata"
REQUEST_COOKIE_NAME = "__Host-dcvsp-saml"
REQUEST_LIFETIME_SECONDS = 600
REQUEST_COOKIE_VERSION = "r1"
CLOCK_SKEW_SECONDS = 60
MAX_METADATA_BYTES = 1024 * 1024
METADATA_FETCH_TIMEOUT = 10
MAX_USER_LENGTH = 256
SESSION_COOKIE_VERSION = "s1"
MAX_RESPONSE_BYTES = 192 * 1024

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
DSIG_NS = "http://www.w3.org/2000/09/xmldsig#"
# Allowlists: SHA-1 (and anything weaker or unusual) is refused.
SIGNATURE_ALGORITHMS = frozenset(
    {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
    }
)
DIGEST_ALGORITHMS = frozenset(
    {
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384",
        "http://www.w3.org/2001/04/xmlenc#sha512",
    }
)

# Attribute names looked up, case-insensitively, for the e-mail address and the name.
EMAIL_ATTRIBUTES = (
    "email",
    "mail",
    "emailaddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
)
NAME_ATTRIBUTES = (
    "name",
    "displayname",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
)


class SamlError(Exception):
    """A sign-in that is refused. `reason` is a short code for the event log."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def quiet_library_logging() -> None:
    """pysaml2 logs whole decoded responses (NameID, attributes) at error level. The event
    log is the record; nothing from the library reaches stderr."""
    library = logging.getLogger("saml2")
    library.handlers[:] = [logging.NullHandler()]
    library.propagate = False
    library.setLevel(logging.CRITICAL + 1)


def parse_allowed_users(text: str | None) -> frozenset[str]:
    """Comma list to a set of lower-case names. Empty: no allowlist."""
    if not text:
        return frozenset()
    return frozenset(item.strip().lower() for item in text.split(",") if item.strip())


def read_idp_metadata(
    url: str | None = None,
    path: str | None = None,
    opener: Callable[..., object] = urllib.request.urlopen,
) -> str:
    """The IdP metadata XML, from an https URL or a file. Raises SamlError."""
    if path:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(MAX_METADATA_BYTES + 1)
        except OSError as error:
            raise SamlError("metadata_unreadable", f"{path}: {error.strerror}") from error
    elif url:
        if not url.lower().startswith("https://"):
            raise SamlError("metadata_unreadable", "the metadata URL must use https")
        try:
            with opener(url, timeout=METADATA_FETCH_TIMEOUT) as response:  # noqa: S310
                raw = response.read(MAX_METADATA_BYTES + 1)
        except Exception as error:  # noqa: BLE001 - any fetch failure refuses the start
            raise SamlError("metadata_unreadable", f"{url}: {type(error).__name__}") from error
    else:
        raise SamlError("metadata_unreadable", "no metadata URL or file")
    if len(raw) > MAX_METADATA_BYTES:
        raise SamlError("metadata_unreadable", "metadata is larger than 1 MiB")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SamlError("metadata_unreadable", "metadata is not UTF-8") from error


class ReplayCache:
    """Ids already accepted (assertion ids, and request ids that were answered), kept until
    they would have expired anyway. Only a response that passed every check adds to it, so
    an unauthenticated caller cannot fill it."""

    def __init__(self, clock: Callable[[], float] = time.time, limit: int = 10000) -> None:
        self.clock = clock
        self.limit = limit
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, float] = OrderedDict()

    def first_use(self, assertion_id: str, expires: float) -> bool:
        now = self.clock()
        with self._lock:
            for key in [key for key, until in self._seen.items() if until <= now]:
                del self._seen[key]
            if assertion_id in self._seen:
                return False
            self._seen[assertion_id] = max(expires, now) + CLOCK_SKEW_SECONDS
            while len(self._seen) > self.limit:
                self._seen.popitem(last=False)
            return True


@dataclass(frozen=True)
class SamlIdentity:
    user: str  # the NameID
    email: str
    name: str
    session_not_on_or_after: float | None = None


@dataclass(frozen=True)
class LoginRedirect:
    request_id: str
    location: str


def _first_value(attributes: dict, names: Iterable[str]) -> str:
    lowered = {str(key).lower(): value for key, value in attributes.items()}
    for name in names:
        values = lowered.get(name)
        if isinstance(values, list | tuple):
            values = values[0] if values else ""
        if values:
            return str(values).strip()
    return ""


def _timestamp(text: str | None) -> float | None:
    if not text:
        return None
    from saml2.time_util import str_to_time

    try:
        return float(calendar.timegm(str_to_time(text)))
    except (ValueError, TypeError, OverflowError):
        return None


class SamlProvider:
    """The service provider side, built on pysaml2."""

    def __init__(
        self,
        public_origin: str,
        idp_metadata: str,
        xmlsec_binary: str = "xmlsec1",
        clock: Callable[[], float] = time.time,
    ) -> None:
        from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
        from saml2.client import Saml2Client
        from saml2.config import SPConfig

        quiet_library_logging()
        binary = shutil.which(xmlsec_binary)
        if binary is None:
            raise SamlError(
                "xmlsec1_missing", f"{xmlsec_binary} not found; install the xmlsec1 package"
            )
        origin = public_origin.rstrip("/")
        self.entity_id = origin + METADATA_PATH
        self.acs_url = origin + ACS_PATH
        self.clock = clock
        settings = {
            "entityid": self.entity_id,
            "xmlsec_binary": binary,
            "metadata": {"inline": [idp_metadata]},
            "accepted_time_diff": CLOCK_SKEW_SECONDS,
            "allow_unknown_attributes": True,
            "service": {
                "sp": {
                    "endpoints": {
                        "assertion_consumer_service": [(self.acs_url, BINDING_HTTP_POST)],
                    },
                    "allow_unsolicited": False,
                    "authn_requests_signed": False,
                    "logout_requests_signed": False,
                    "want_response_signed": False,
                    "want_assertions_signed": False,
                    "want_assertions_or_response_signed": True,
                }
            },
        }
        try:
            config = SPConfig()
            config.load(settings)
            self.client = Saml2Client(config=config)
        except Exception as error:  # noqa: BLE001 - malformed metadata refuses the start
            raise SamlError("metadata_invalid", type(error).__name__) from error
        providers = list(self.client.metadata.identity_providers())
        if len(providers) != 1:
            raise SamlError(
                "metadata_invalid",
                f"expected one identity provider in the metadata, found {len(providers)}",
            )
        self.idp_entity_id = providers[0]
        try:
            locations = self.client.metadata.single_sign_on_service(
                self.idp_entity_id, BINDING_HTTP_REDIRECT
            )
        except Exception:  # noqa: BLE001
            locations = []
        if not locations:
            raise SamlError(
                "metadata_invalid", "the identity provider has no HTTP-Redirect sign-in endpoint"
            )
        self._redirect_binding = BINDING_HTTP_REDIRECT
        self._post_binding = BINDING_HTTP_POST
        self.replay = ReplayCache(clock)

    def begin(self) -> LoginRedirect:
        """A new AuthnRequest and the URL that carries it. The caller binds the id to the
        browser with a signed cookie; the server keeps no state per request."""
        request_id, info = self.client.prepare_for_authenticate(
            entityid=self.idp_entity_id, binding=self._redirect_binding
        )
        location = dict(info["headers"]).get("Location", "")
        if not location.lower().startswith("https://"):
            raise SamlError("metadata_invalid", "the sign-in endpoint is not https")
        return LoginRedirect(request_id, location)

    def sp_metadata(self) -> str:
        from saml2.metadata import create_metadata_string

        return create_metadata_string(
            None, config=self.client.config, valid=None, sign=False
        ).decode("utf-8")

    def consume(
        self, saml_response: str, request_id: str | None, request_issued: float | None = None
    ) -> SamlIdentity:
        """Validate a base64 Response for the request this browser started. Raises SamlError.

        `request_id` comes from the browser's verified request cookie.
        """
        if not saml_response:
            raise SamlError("no_response")
        if not request_id:
            raise SamlError("no_request", "the browser has no pending sign-in")
        check_structure(saml_response)
        try:
            response = self.client.parse_authn_request_response(
                saml_response, self._post_binding, outstanding={request_id: "/"}
            )
        except Exception as error:  # noqa: BLE001 - every library error refuses the sign-in
            # The type only: library messages can quote the response.
            raise SamlError("invalid_response", type(error).__name__) from error
        if response is None:
            raise SamlError("invalid_response", "the response could not be read")
        if response.in_response_to != request_id:
            raise SamlError("wrong_request", "InResponseTo does not match the request")
        assertion = response.assertion
        if assertion is None or not getattr(assertion, "id", None):
            raise SamlError("invalid_response", "no assertion")
        self._check_confirmations(assertion, request_id)
        conditions = assertion.conditions
        expires = _timestamp(conditions.not_on_or_after if conditions else None)
        if expires is None:
            expires = self.clock() + 3600
        request_expires = (request_issued or self.clock()) + REQUEST_LIFETIME_SECONDS
        if not self.replay.first_use("request:" + request_id, request_expires):
            raise SamlError("replay", "this sign-in request was already answered")
        if not self.replay.first_use("assertion:" + assertion.id, expires):
            raise SamlError("replay", "this assertion was already used")
        name_id = response.name_id
        user = (getattr(name_id, "text", "") or "").strip()
        if not user:
            raise SamlError("no_subject", "the assertion names no user")
        attributes = response.get_identity() or {}
        session_end = None
        for statement in assertion.authn_statement or []:
            session_end = _timestamp(statement.session_not_on_or_after) or session_end
        return SamlIdentity(
            user=user[:MAX_USER_LENGTH],
            email=_first_value(attributes, EMAIL_ATTRIBUTES)[:MAX_USER_LENGTH],
            name=clean_display_name(_first_value(attributes, NAME_ATTRIBUTES)),
            session_not_on_or_after=session_end,
        )

    def _check_confirmations(self, assertion, request_id: str) -> None:  # noqa: ANN001
        """Every subject confirmation must name this ACS URL and this request."""
        subject = assertion.subject
        confirmations = subject.subject_confirmation if subject else []
        if not confirmations:
            raise SamlError("invalid_response", "no subject confirmation")
        for confirmation in confirmations:
            data = confirmation.subject_confirmation_data
            if data is None or data.recipient != self.acs_url:
                raise SamlError("wrong_recipient", "the recipient is not this page")
            if data.in_response_to != request_id:
                raise SamlError("wrong_request", "the assertion answers another request")


def check_structure(saml_response: str) -> None:
    """Refuse shapes that signature-wrapping attacks need, and weak algorithms.

    Exactly one Assertion in the whole document, as a direct child of the Response; no
    EncryptedAssertion; every signature uses SHA-256 or stronger.
    """
    try:
        raw = base64.b64decode(saml_response, validate=False)
    except (binascii.Error, ValueError) as error:
        raise SamlError("invalid_response", "not base64") from error
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SamlError("invalid_response", "the response is too large")
    try:
        root = ElementTree.fromstring(raw, forbid_dtd=True)
    except Exception as error:  # noqa: BLE001 - malformed or hostile XML
        raise SamlError("invalid_response", type(error).__name__) from error
    if root.tag != f"{{{SAMLP_NS}}}Response":
        raise SamlError("invalid_response", "not a SAML Response")
    assertions = list(root.iter(f"{{{SAML_NS}}}Assertion"))
    direct = [child for child in root if child.tag == f"{{{SAML_NS}}}Assertion"]
    if len(assertions) != 1 or len(direct) != 1:
        raise SamlError("invalid_response", "the response must hold exactly one assertion")
    if any(True for _ in root.iter(f"{{{SAML_NS}}}EncryptedAssertion")):
        raise SamlError("invalid_response", "encrypted assertions are not supported")
    for method in root.iter(f"{{{DSIG_NS}}}SignatureMethod"):
        if method.get("Algorithm") not in SIGNATURE_ALGORITHMS:
            raise SamlError("weak_algorithm", "signature algorithm is not SHA-256 or stronger")
    for method in root.iter(f"{{{DSIG_NS}}}DigestMethod"):
        if method.get("Algorithm") not in DIGEST_ALGORITHMS:
            raise SamlError("weak_algorithm", "digest algorithm is not SHA-256 or stronger")


# ----- session cookie ------------------------------------------------------------------


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class SamlSession:
    session_id: str
    issued: int
    expires: int
    user: str
    display_name: str

    @property
    def short_id(self) -> str:
        return self.session_id[:8]

    @property
    def identity(self) -> str:
        return f"saml user {self.user}"


class SamlSessionCodec:
    """HMAC-SHA256 signed cookie that holds the signed-in user.

    The signature is bound to the SP entity id and the allowlist, so that a change to
    either ends every session.
    """

    def __init__(
        self,
        signing_key: Callable[[], bytes],
        binding: str,
        lifetime_seconds: float,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.signing_key = signing_key
        self.binding = hashlib.sha256(binding.encode("utf-8")).digest()
        self.lifetime_seconds = lifetime_seconds
        self.clock = clock

    def _signature(self, payload: str) -> bytes:
        key = self.signing_key()
        if len(key) < MIN_SIGNING_KEY_BYTES:
            raise SecretError("signing key is shorter than 32 bytes")
        return hmac.new(key, payload.encode("ascii") + b"|" + self.binding, hashlib.sha256).digest()

    def issue(
        self, user: str, display_name: str = "", not_after: float | None = None
    ) -> tuple[str, SamlSession]:
        issued = int(self.clock())
        expires = issued + int(self.lifetime_seconds)
        if not_after is not None:
            expires = max(issued + 1, min(expires, int(not_after)))
        session_id = secrets.token_hex(16)
        name = clean_display_name(display_name)
        payload = ".".join(
            [
                SESSION_COOKIE_VERSION,
                str(issued),
                str(expires),
                session_id,
                _b64encode(user.encode("utf-8")),
                _b64encode(name.encode("utf-8")),
            ]
        )
        value = payload + "." + _b64encode(self._signature(payload))
        return value, SamlSession(session_id, issued, expires, user, name)

    def verify(self, value: str | None) -> SamlSession | None:
        if not value or len(value) > MAX_COOKIE_LENGTH:
            return None
        try:
            payload, signature_text = value.rsplit(".", 1)
            signature = _b64decode(signature_text)
            expected = self._signature(payload)
        except (ValueError, UnicodeError, SecretError):
            return None
        if not hmac.compare_digest(signature, expected):
            return None
        parts = payload.split(".")
        if len(parts) != 6 or parts[0] != SESSION_COOKIE_VERSION:
            return None
        try:
            issued = int(parts[1])
            expires = int(parts[2])
            user = _b64decode(parts[4]).decode("utf-8")
            name = _b64decode(parts[5]).decode("utf-8")
        except (ValueError, UnicodeError):
            return None
        now = self.clock()
        if now >= expires or issued > now + 60 or not user:
            return None
        return SamlSession(parts[3], issued, expires, user, clean_display_name(name))

    def set_cookie_header(self, value: str, max_age: int | None = None) -> str:
        age = int(self.lifetime_seconds) if max_age is None else max_age
        return f"{COOKIE_NAME}={value}; Max-Age={age}; Path=/; Secure; HttpOnly; SameSite=Strict"


class RequestCookieCodec:
    """The pending sign-in lives in the browser, not on the server: the request id and its
    issue time, HMAC-SHA256 signed with the session signing key. A flood of /login calls
    therefore cannot push out anyone else's pending sign-in."""

    def __init__(
        self,
        signing_key: Callable[[], bytes],
        lifetime_seconds: float = REQUEST_LIFETIME_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.signing_key = signing_key
        self.lifetime_seconds = lifetime_seconds
        self.clock = clock

    def _signature(self, payload: str) -> bytes:
        key = self.signing_key()
        if len(key) < MIN_SIGNING_KEY_BYTES:
            raise SecretError("signing key is shorter than 32 bytes")
        # Domain separation from the session cookie, which uses the same key.
        return hmac.new(key, b"saml-request|" + payload.encode("ascii"), hashlib.sha256).digest()

    def issue(self, request_id: str) -> str:
        payload = ".".join(
            [REQUEST_COOKIE_VERSION, str(int(self.clock())), _b64encode(request_id.encode())]
        )
        return payload + "." + _b64encode(self._signature(payload))

    def verify(self, value: str | None) -> tuple[str, int] | None:
        """(request id, issue time) for a genuine, unexpired cookie; else None."""
        if not value or len(value) > 512:
            return None
        try:
            payload, signature_text = value.rsplit(".", 1)
            signature = _b64decode(signature_text)
            expected = self._signature(payload)
        except (ValueError, UnicodeError, SecretError):
            return None
        if not hmac.compare_digest(signature, expected):
            return None
        parts = payload.split(".")
        if len(parts) != 3 or parts[0] != REQUEST_COOKIE_VERSION:
            return None
        try:
            issued = int(parts[1])
            request_id = _b64decode(parts[2]).decode("ascii")
        except (ValueError, UnicodeError):
            return None
        now = self.clock()
        if now >= issued + self.lifetime_seconds or issued > now + 60 or not request_id:
            return None
        return request_id, issued

    def set_cookie_header(self, value: str) -> str:
        """SameSite=None: the identity provider's POST to the ACS is cross-site."""
        return (
            f"{REQUEST_COOKIE_NAME}={value}; Max-Age={int(self.lifetime_seconds)}; Path=/; "
            "Secure; HttpOnly; SameSite=None"
        )


def clear_request_cookie_header() -> str:
    return f"{REQUEST_COOKIE_NAME}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=None"
