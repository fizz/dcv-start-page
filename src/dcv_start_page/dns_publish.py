"""Optional: keep one A record pointed at the desktop's current mesh address."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from dcv_start_page.events import EventLog, Throttle
from dcv_start_page.tailnet import MeshClient, select_peer


@dataclass(frozen=True)
class DnsStatus:
    ready: bool
    message: str


class DnsPublisher:
    """Publishes with UPSERT only. It never lists or reads the hosted zone."""

    def __init__(
        self,
        route53_client,
        mesh: MeshClient,
        events: EventLog,
        zone_id: str,
        record_name: str,
        node_name: str,
        ttl: int = 30,
        settle_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        throttle: Throttle | None = None,
    ) -> None:
        self.route53 = route53_client
        self.mesh = mesh
        self.events = events
        self.zone_id = zone_id.removeprefix("/hostedzone/")
        self.record_name = record_name.rstrip(".") + "."
        self.node_name = node_name
        self.ttl = ttl
        self.settle_seconds = settle_seconds
        self.clock = clock
        self.throttle = throttle or Throttle(60.0, clock)
        self._lock = threading.Lock()
        self._published_address: str | None = None
        self._change_id: str | None = None
        self._in_sync_at: float | None = None
        self._ready_logged = False

    def _not_ready(self, message: str, detail: str) -> DnsStatus:
        if self.throttle.allow("dns_not_ready:" + detail):
            self.events.write("dns_not_ready", record=self.record_name, error=detail[:300])
        return DnsStatus(False, message)

    def check(self) -> DnsStatus:
        with self._lock:
            try:
                address = select_peer(self.mesh.peers(), self.node_name)
            except Exception as error:  # noqa: BLE001 - fail closed
                return self._not_ready(
                    "Waiting for the desktop to join the private network.", str(error)
                )
            if address != self._published_address:
                try:
                    response = self.route53.change_resource_record_sets(
                        HostedZoneId=self.zone_id,
                        ChangeBatch={
                            "Comment": "dcv-start-page",
                            "Changes": [{
                                "Action": "UPSERT",
                                "ResourceRecordSet": {
                                    "Name": self.record_name,
                                    "Type": "A",
                                    "TTL": self.ttl,
                                    "ResourceRecords": [{"Value": address}],
                                },
                            }],
                        },
                    )
                except Exception as error:  # noqa: BLE001 - fail closed
                    return self._not_ready(
                        "Waiting to publish the desktop's address in DNS.", str(error)
                    )
                change_info = response.get("ChangeInfo") or {}
                self._published_address = address
                self._change_id = change_info.get("Id")
                self._in_sync_at = None
                self._ready_logged = False
                self.events.write("dns_publish", record=self.record_name, address=address,
                                  change_id=self._change_id)
                if change_info.get("Status") == "INSYNC":
                    self._mark_in_sync()
            if self._in_sync_at is None:
                try:
                    response = self.route53.get_change(Id=self._change_id)
                except Exception as error:  # noqa: BLE001 - fail closed
                    return self._not_ready(
                        "Waiting for the DNS change to reach all name servers.", str(error)
                    )
                if (response.get("ChangeInfo") or {}).get("Status") != "INSYNC":
                    return DnsStatus(False, "Waiting for the DNS change to reach all name servers.")
                self._mark_in_sync()
            waited = self.clock() - self._in_sync_at  # type: ignore[operator]
            if waited < self.settle_seconds:
                remaining = int(self.settle_seconds - waited + 0.999)
                return DnsStatus(
                    False,
                    f"The desktop's new address is published; waiting about {remaining} "
                    "seconds for old DNS answers to expire.",
                )
            if not self._ready_logged:
                self._ready_logged = True
                self.events.write("dns_ready", record=self.record_name,
                                  address=self._published_address)
            return DnsStatus(True, "DNS is ready.")

    def _mark_in_sync(self) -> None:
        self._in_sync_at = self.clock()
        self.events.write("dns_in_sync", record=self.record_name, change_id=self._change_id)
