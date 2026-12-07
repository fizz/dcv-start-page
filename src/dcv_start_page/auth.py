"""Password mode: SSM-held password, signed session cookies, rate limits, origin checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import math
import secrets
import threading
import time
import unicodedata
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from dcv_start_page.config import normalise_origin
from dcv_start_page.events import EventLog

COOKIE_NAME = "__Host-dcvsp"
COOKIE_VERSION = "v1"
MAX_COOKIE_LENGTH = 2048
MAX_DISPLAY_NAME = 64
MIN_SIGNING_KEY_BYTES = 32


class SecretError(Exception):
    pass


class SecretSource:
    """Reads one SSM SecureString with decryption, and re-reads it after an interval.

    A failed re-read keeps the last good value. The value is never logged.
    """

    def __init__(
        self,
        ssm_client,
        parameter_name: str,
        events: EventLog,
        refresh_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ssm = ssm_client
        self.parameter_name = parameter_name
        self.events = events
        self.refresh_seconds = refresh_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._value: str | None = None
        self._next_refresh = 0.0

    def _fetch(self) -> str:
        response = self.ssm.get_parameter(Name=self.parameter_name, WithDecryption=True)
        value = (response.get("Parameter") or {}).get("Value")
        if not isinstance(value, str) or not value:
            raise SecretError(f"parameter {self.parameter_name} is empty")
        return value

    def load(self) -> None:
        """Initial read. Raises SecretError, so that the service refuses to start."""
        try:
            value = self._fetch()
        except Exception as error:
            raise SecretError(
                f"cannot read SSM parameter {self.parameter_name}: {type(error).__name__}"
            ) from error
        with self._lock:
            self._value = value
            self._next_refresh = self.clock() + self.refresh_seconds

    def get(self) -> str:
        with self._lock:
            due = self.clock() >= self._next_refresh
            if due:
                # Push the deadline first so that concurrent requests do not all refresh.
                self._next_refresh = self.clock() + self.refresh_seconds
        if due:
            try:
                value = self._fetch()
            except Exception as error:  # noqa: BLE001 - keep the last good value
                self.events.write("secret_refresh_failed", parameter=self.parameter_name,
                                  error=type(error).__name__)
            else:
                with self._lock:
                    self._value = value
        with self._lock:
            if self._value is None:
                raise SecretError(f"parameter {self.parameter_name} was never read")
            return self._value


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def password_matches(candidate: str, current: str) -> bool:
    """Constant-time comparison of fixed-length digests: no content or length leaks."""
    return hmac.compare_digest(_digest(candidate), _digest(current))


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def clean_display_name(raw: str) -> str:
    """Keep printable characters only, collapse spaces, cap the length. Not verified."""
    printable = "".join(
        character for character in raw
        if not unicodedata.category(character).startswith("C")
    )
    return " ".join(printable.split())[:MAX_DISPLAY_NAME]


@dataclass(frozen=True)
class Session:
    session_id: str
    issued: int
    expires: int
    display_name: str

    @property
    def short_id(self) -> str:
        return self.session_id[:8]

    @property
    def identity(self) -> str:
        return f"password session {self.short_id}"


class SessionCodec:
    """HMAC-SHA256 signed cookie values bound to a digest of the current password.

    A password change therefore invalidates every session.
    """

    def __init__(
        self,
        password: Callable[[], str],
        signing_key: Callable[[], bytes],
        lifetime_seconds: float,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.password = password
        self.signing_key = signing_key
        self.lifetime_seconds = lifetime_seconds
        self.clock = clock

    def _signature(self, payload: str) -> bytes:
        key = self.signing_key()
        if len(key) < MIN_SIGNING_KEY_BYTES:
            raise SecretError("signing key is shorter than 32 bytes")
        bound = payload.encode("ascii") + b"|" + _digest(self.password())
        return hmac.new(key, bound, hashlib.sha256).digest()

    def issue(self, display_name: str = "") -> tuple[str, Session]:
        issued = int(self.clock())
        expires = issued + int(self.lifetime_seconds)
        session_id = secrets.token_hex(16)
        name = clean_display_name(display_name)
        payload = ".".join(
            [COOKIE_VERSION, str(issued), str(expires), session_id,
             _b64encode(name.encode("utf-8"))]
        )
        value = payload + "." + _b64encode(self._signature(payload))
        return value, Session(session_id, issued, expires, name)

    def verify(self, value: str | None) -> Session | None:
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
        if len(parts) != 5 or parts[0] != COOKIE_VERSION:
            return None
        try:
            issued = int(parts[1])
            expires = int(parts[2])
            name = _b64decode(parts[4]).decode("utf-8")
        except (ValueError, UnicodeError):
            return None
        now = self.clock()
        if now >= expires or issued > now + 60:
            return None
        return Session(parts[3], issued, expires, clean_display_name(name))

    def set_cookie_header(self, value: str) -> str:
        return (
            f"{COOKIE_NAME}={value}; Max-Age={int(self.lifetime_seconds)}; Path=/; "
            "Secure; HttpOnly; SameSite=Strict"
        )

    @staticmethod
    def clear_cookie_header() -> str:
        return f"{COOKIE_NAME}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"


def read_cookie(cookie_header: str | None, name: str = COOKIE_NAME) -> str | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        key, separator, value = part.strip().partition("=")
        if separator and key == name:
            return value
    return None


class RateLimiter:
    """Sliding-window limit on failed sign-ins: per source address and in total."""

    MAX_TRACKED_ADDRESSES = 10000

    def __init__(
        self,
        per_address: int = 5,
        window_seconds: float = 900.0,
        global_limit: int = 50,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.per_address = per_address
        self.window_seconds = window_seconds
        self.global_limit = global_limit
        self.clock = clock
        self._lock = threading.Lock()
        self._by_address: dict[str, deque[float]] = {}
        self._global: deque[float] = deque()

    def _prune(self, entries: deque[float], now: float) -> None:
        while entries and entries[0] <= now - self.window_seconds:
            entries.popleft()

    def retry_after(self, address: str) -> int:
        """Seconds until a sign-in from this address is allowed again; 0 when allowed now."""
        now = self.clock()
        with self._lock:
            waits = []
            entries = self._by_address.get(address)
            if entries is not None:
                self._prune(entries, now)
                if not entries:
                    del self._by_address[address]
                elif len(entries) >= self.per_address:
                    waits.append(entries[-self.per_address] + self.window_seconds - now)
            self._prune(self._global, now)
            if len(self._global) >= self.global_limit:
                waits.append(self._global[-self.global_limit] + self.window_seconds - now)
            if not waits:
                return 0
            return max(1, math.ceil(max(waits)))

    def record_failure(self, address: str) -> None:
        now = self.clock()
        with self._lock:
            if (address not in self._by_address
                    and len(self._by_address) >= self.MAX_TRACKED_ADDRESSES):
                for key in [key for key, value in self._by_address.items()
                            if not value or value[-1] <= now - self.window_seconds]:
                    del self._by_address[key]
            self._by_address.setdefault(address, deque()).append(now)
            self._global.append(now)
            limit = max(self.per_address, self.global_limit) * 2
            while len(self._global) > limit:
                self._global.popleft()


def client_address(peer: str, headers: Mapping[str, str], trusted_proxy: str | None) -> str:
    """The TCP peer, unless the peer is the trusted proxy: then its forwarded header."""
    if trusted_proxy and peer == trusted_proxy:
        forwarded = headers.get("X-Forwarded-For") or ""
        for candidate in reversed([item.strip() for item in forwarded.split(",")]):
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
    return peer


def origin_allowed(headers: Mapping[str, str], expected_origin: str | None) -> bool:
    """A state-changing POST needs an Origin (or else Referer) that matches the expected one."""
    if not expected_origin:
        return False
    expected = normalise_origin(expected_origin)
    origin_header = headers.get("Origin")
    if origin_header:
        return normalise_origin(origin_header) == expected
    referer_header = headers.get("Referer")
    if referer_header:
        return normalise_origin(referer_header) == expected
    return False
