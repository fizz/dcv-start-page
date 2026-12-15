"""Find the target instances, read their state and status checks, and start one."""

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

# The instance tag that names a desktop's own DCV host name.
DEFAULT_HOST_TAG = "DcvHost"


class ResolveError(Exception):
    """The target matched no instance."""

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
    name: str = ""
    dcv_host: str = ""

    @property
    def label(self) -> str:
        return self.name or self.instance_id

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


def _tag(instance: dict, key: str) -> str:
    for item in instance.get("Tags", []) or []:
        if item.get("Key") == key:
            return str(item.get("Value") or "")
    return ""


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
        self._cached_ids: tuple[str, ...] = ()
        self._expires = 0.0
        self._last_ids: tuple[str, ...] = ()

    def filters(self) -> list[dict]:
        return [
            {"Name": f"tag:{self.tag_key}", "Values": [self.tag_value]},
            {"Name": "instance-state-name", "Values": list(LOOKUP_STATES)},
        ]

    def resolve_all(self) -> list[str]:
        """Every instance id that the target matches, sorted. Raises ResolveError on none."""
        if not self.tag_key:
            return [self.fixed_id]  # type: ignore[list-item]
        with self._lock:
            if self._cached_ids and self.clock() < self._expires:
                return list(self._cached_ids)
        instances = describe_all(self.ec2, Filters=self.filters())
        ids = tuple(sorted({item.get("InstanceId", "") for item in instances
                            if item.get("InstanceId")}))
        if not ids:
            raise ResolveError(
                f"no instance has tag {self.tag_key}={self.tag_value} (0 matches)", count=0)
        with self._lock:
            if self._last_ids and self._last_ids != ids:
                self.events.write("instances_changed", old_ids=list(self._last_ids),
                                  new_ids=list(ids))
            self._last_ids = ids
            self._cached_ids = ids
            self._expires = self.clock() + self.cache_seconds
        return list(ids)

    def forget(self) -> None:
        with self._lock:
            self._cached_ids = ()
            self._expires = 0.0


class Desktop:
    def __init__(self, ec2_client, resolver: InstanceResolver,
                 host_tag: str = DEFAULT_HOST_TAG) -> None:
        self.ec2 = ec2_client
        self.resolver = resolver
        self.host_tag = host_tag

    def views(self) -> list[InstanceView]:
        """Read the state of every target, in id order. Raises ResolveError or DesktopError."""
        instance_ids = self.resolver.resolve_all()
        try:
            instances = describe_all(self.ec2, InstanceIds=instance_ids)
        except Exception as error:
            self.resolver.forget()
            raise DesktopError(str(error)) from error
        by_id = {item.get("InstanceId"): item for item in instances}
        if set(by_id) != set(instance_ids):
            self.resolver.forget()
            raise DesktopError(
                f"describe returned {len(by_id)} instances for {len(instance_ids)} ids")
        views = []
        for instance_id in instance_ids:
            instance = by_id[instance_id]
            state = (instance.get("State") or {}).get("Name") or "unknown"
            if state in ("shutting-down", "terminated"):
                # A cached id points at a replaced instance; look again next time.
                self.resolver.forget()
            views.append(InstanceView(
                instance_id=instance_id,
                state=state,
                reason=instance.get("StateTransitionReason") or "",
                reason_code=(instance.get("StateReason") or {}).get("Code") or "",
                name=_tag(instance, "Name"),
                dcv_host=_tag(instance, self.host_tag),
            ))
        return views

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
