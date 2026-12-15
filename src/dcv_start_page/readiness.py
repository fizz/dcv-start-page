"""Decide whether a connection to the desktop can work. Anything unclear is "not ready"."""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from dcv_start_page.dns_publish import DnsPublisher
from dcv_start_page.ec2 import Desktop, InstanceView, StatusChecks
from dcv_start_page.events import EventLog, Throttle

MESSAGE_READY = "The desktop is ready. Connect below."
MESSAGE_NOT_RUNNING = "The desktop is not running."
MESSAGE_CHECKS_NOT_STARTED = "Starting; AWS has not started its status checks yet."
MESSAGE_IMPAIRED = (
    "AWS reports this desktop as impaired, so a connection will not work. "
    "A stop and then a start usually fixes this; ask the person who looks after the desktop."
)
MESSAGE_CHECKS_UNREADABLE = (
    "The desktop's status checks cannot be read at the moment. This page keeps trying."
)
MESSAGE_DCV_PENDING = (
    "The desktop is up. Waiting for its remote display service (DCV) to answer."
)
MESSAGE_NO_HOST = (
    "The desktop is running, but this page does not know its address, so it cannot offer "
    "a connection. Tell the person who looks after the desktop."
)


@dataclass(frozen=True)
class Readiness:
    ready: bool
    message: str


def status_check_readiness(checks: StatusChecks | None) -> Readiness:
    if checks is None:
        return Readiness(False, MESSAGE_CHECKS_NOT_STARTED)
    values = (checks.system, checks.instance)
    if "impaired" in values:
        return Readiness(False, MESSAGE_IMPAIRED)
    passed = sum(1 for value in values if value == "ok")
    if passed == 2:
        return Readiness(True, MESSAGE_READY)
    return Readiness(
        False, f"AWS has passed {passed} of 2 status checks; the desktop opens when both pass."
    )


def tls_probe(host: str, port: int, timeout: float) -> bool:
    """True when a TLS handshake with host:port completes within the timeout.

    This is a reachability probe only. No data is sent, so the certificate is not verified
    (DCV servers often present a self-signed certificate on the private address).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            raw_socket.settimeout(timeout)
            with context.wrap_socket(raw_socket, server_hostname=host):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


class ReadinessChecker:
    def __init__(
        self,
        desktop: Desktop,
        events: EventLog,
        throttle: Throttle,
        dns: DnsPublisher | None = None,
        dcv_probe: Callable[[str], bool] | None = None,
    ) -> None:
        self.desktop = desktop
        self.events = events
        self.throttle = throttle
        self.dns = dns
        self.dcv_probe = dcv_probe

    def _publishes(self, host: str) -> bool:
        """True when the DNS publisher owns this host's record."""
        if self.dns is None:
            return False
        return host.rstrip(".").lower() + "." == self.dns.record_name.lower()

    def evaluate(self, view: InstanceView, host: str) -> Readiness:
        """Decide readiness of one desktop, reached at host."""
        if view.state != "running":
            return Readiness(False, MESSAGE_NOT_RUNNING)
        if not host:
            return Readiness(False, MESSAGE_NO_HOST)
        try:
            checks = self.desktop.status_checks(view.instance_id)
        except Exception as error:  # noqa: BLE001 - fail closed
            if self.throttle.allow("status_checks_unreadable"):
                self.events.write("status_checks_unreadable", instance_id=view.instance_id,
                                  error=str(error)[:300])
            return Readiness(False, MESSAGE_CHECKS_UNREADABLE)
        result = status_check_readiness(checks)
        if not result.ready:
            return result
        if self.dns is not None and self._publishes(host):
            try:
                dns_status = self.dns.check()
            except Exception:  # noqa: BLE001 - fail closed
                return Readiness(False, "Waiting for DNS to be ready.")
            if not dns_status.ready:
                return Readiness(False, dns_status.message)
        if self.dcv_probe is not None:
            try:
                reachable = self.dcv_probe(host)
            except Exception:  # noqa: BLE001 - fail closed
                reachable = False
            if not reachable:
                return Readiness(False, MESSAGE_DCV_PENDING)
        return Readiness(True, MESSAGE_READY)
