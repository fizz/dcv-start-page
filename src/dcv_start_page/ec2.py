"""Find the one target instance, read its state and status checks, and start it."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from dcv_start_page.events import EventLog

# Shutting-down and terminated instances are excluded: they can never be started.
LOOKUP_STATES = ("pending", "running", "stopping", "stopped")

# State reason codes that mean "AWS accepted the start but could not place the instance".
START_FAILED_CODES = ("Server.InternalError", "Server.InsufficientInstanceCapacity")


class ResolveError(Exception):
    """The target could not be resolved to exactly one instance."""

    def __init__(self, message: str, count: int | None = None, ids: list[str] | None = None):
        super().__init__(message)
        self.count = count
        self.ids = ids or []


class DesktopError(Exception):
    """EC2 could not be read."""


@dataclass(frozen=True)
class InstanceView:
    instance_id: str
    state: str
    reason: str
    reason_code: str

    @property
    def start_failed(self) -> bool:
        if self.state != "stopped":
            return False
        if self.reason_code in START_FAILED_CODES:
            return True
        return any(code in self.reason for code in START_FAILED_CODES)


@dataclass(frozen=True)
class StatusChecks:
    system: str
    instance: str


def _instances(reservations_page: dict) -> list[dict]:
    found = []
    for reservation in reservations_page.get("Reservations", []) or []:
        found.extend(reservation.get("Instances", []) or [])
    return found


def describe_all(ec2_client, **kwargs) -> list[dict]:
    """Call DescribeInstances and follow NextToken. All filters go in one Filters list."""
    instances: list[dict] = []
    next_token = None
    for _ in range(100):
        call_args = dict(kwargs)
        if next_token:
            call_args["NextToken"] = next_token
        page = ec2_client.describe_instances(**call_args)
        instances.extend(_instances(page))
        next_token = page.get("NextToken")
        if not next_token:
            break
    return instances


class InstanceResolver:
    def __init__(
        self,
        ec2_client,
        events: EventLog,
        tag_key: str | None = None,
        tag_value: str | None = None,
        instance_id: str | None = None,
        cache_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not ((tag_key and tag_value) or instance_id):
            raise ValueError("a tag key and value, or an instance id, is required")
        self.ec2 = ec2_client
        self.events = events
        self.tag_key = tag_key
        self.tag_value = tag_value
        self.fixed_id = instance_id
        self.cache_seconds = cache_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._cached_id: str | None = None
        self._expires = 0.0
        self._last_id: str | None = None

    def filters(self) -> list[dict]:
        return [
            {"Name": f"tag:{self.tag_key}", "Values": [self.tag_value]},
            {"Name": "instance-state-name", "Values": list(LOOKUP_STATES)},
        ]

    def resolve(self) -> str:
        if not self.tag_key:
            return self.fixed_id  # type: ignore[return-value]
        with self._lock:
            now = self.clock()
            if self._cached_id and now < self._expires:
                return self._cached_id
        instances = describe_all(self.ec2, Filters=self.filters())
        ids = sorted({item.get("InstanceId", "") for item in instances if item.get("InstanceId")})
        if len(ids) != 1:
            if not ids:
                message = f"no instance has tag {self.tag_key}={self.tag_value} (0 matches)"
            else:
                message = (
                    f"{len(ids)} instances have tag {self.tag_key}={self.tag_value}: "
                    f"{', '.join(ids)}; exactly one is required"
                )
            raise ResolveError(message, count=len(ids), ids=ids)
        resolved = ids[0]
        with self._lock:
            if self._last_id and self._last_id != resolved:
                self.events.write("instance_changed", old_id=self._last_id, new_id=resolved)
            self._last_id = resolved
            self._cached_id = resolved
            self._expires = self.clock() + self.cache_seconds
        return resolved

    def forget(self) -> None:
        with self._lock:
            self._cached_id = None
            self._expires = 0.0


class Desktop:
    def __init__(self, ec2_client, resolver: InstanceResolver) -> None:
        self.ec2 = ec2_client
        self.resolver = resolver

    def view(self) -> InstanceView:
        """Read the current state. Raises ResolveError or DesktopError."""
        instance_id = self.resolver.resolve()
        try:
            instances = describe_all(self.ec2, InstanceIds=[instance_id])
        except Exception as error:
            self.resolver.forget()
            raise DesktopError(str(error)) from error
        if len(instances) != 1:
            self.resolver.forget()
            raise DesktopError(f"describe returned {len(instances)} instances for {instance_id}")
        instance = instances[0]
        state = (instance.get("State") or {}).get("Name") or "unknown"
        if state in ("shutting-down", "terminated"):
            # The cached id points at a replaced instance; look again next time.
            self.resolver.forget()
        return InstanceView(
            instance_id=instance_id,
            state=state,
            reason=instance.get("StateTransitionReason") or "",
            reason_code=(instance.get("StateReason") or {}).get("Code") or "",
        )

    def status_checks(self, instance_id: str) -> StatusChecks | None:
        """Return the two status checks, or None when AWS has not started them."""
        response = self.ec2.describe_instance_status(
            InstanceIds=[instance_id], IncludeAllInstances=True
        )
        statuses = response.get("InstanceStatuses") or []
        if not statuses:
            return None
        record = statuses[0]
        system = (record.get("SystemStatus") or {}).get("Status") or ""
        instance = (record.get("InstanceStatus") or {}).get("Status") or ""
        if not system and not instance:
            return None
        return StatusChecks(system=system, instance=instance)

    def start(self, instance_id: str) -> str:
        """Start the instance; return the state EC2 reports."""
        response = self.ec2.start_instances(InstanceIds=[instance_id])
        starting = response.get("StartingInstances") or [{}]
        return ((starting[0].get("CurrentState") or {}).get("Name")) or "unknown"
