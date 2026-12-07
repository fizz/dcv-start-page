"""Offline stand-ins for EC2, SSM, Route 53 and the mesh client."""

from __future__ import annotations

import json
import subprocess

from botocore.exceptions import ClientError


def client_error(code: str = "UnauthorizedOperation", message: str = "denied") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, "Operation")


def make_instance(instance_id: str, state: str = "stopped", tags: dict | None = None,
                  reason: str = "", reason_code: str = "") -> dict:
    instance = {
        "InstanceId": instance_id,
        "State": {"Name": state},
        "StateTransitionReason": reason,
        "Tags": [{"Key": key, "Value": value} for key, value in (tags or {}).items()],
    }
    if reason_code:
        instance["StateReason"] = {"Code": reason_code, "Message": reason_code}
    return instance


class FakeClock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeEC2:
    def __init__(self, instances: list[dict] | None = None, page_size: int = 1000) -> None:
        self.instances = instances or []
        self.page_size = page_size
        self.describe_calls: list[dict] = []
        self.status_calls: list[dict] = []
        self.start_calls: list[dict] = []
        self.statuses: dict[str, tuple[str, str] | None] = {}
        self.describe_error: Exception | None = None
        self.status_error: Exception | None = None
        self.start_error: Exception | None = None

    def _matches(self, instance: dict, filters: list[dict]) -> bool:
        tags = {item["Key"]: item["Value"] for item in instance.get("Tags", [])}
        for item in filters:
            name, values = item["Name"], item["Values"]
            if name.startswith("tag:"):
                if tags.get(name[4:]) not in values:
                    return False
            elif name == "instance-state-name":
                if instance["State"]["Name"] not in values:
                    return False
            else:
                raise AssertionError(f"unexpected filter {name}")
        return True

    def describe_instances(self, **kwargs) -> dict:
        self.describe_calls.append(kwargs)
        if self.describe_error:
            raise self.describe_error
        selected = self.instances
        if "Filters" in kwargs:
            selected = [item for item in selected if self._matches(item, kwargs["Filters"])]
        if "InstanceIds" in kwargs:
            selected = [item for item in selected if item["InstanceId"] in kwargs["InstanceIds"]]
        start = int(kwargs.get("NextToken") or 0)
        page = selected[start:start + self.page_size]
        response = {"Reservations": [{"Instances": [item]} for item in page]}
        if start + self.page_size < len(selected):
            response["NextToken"] = str(start + self.page_size)
        return response

    def describe_instance_status(self, **kwargs) -> dict:
        self.status_calls.append(kwargs)
        if self.status_error:
            raise self.status_error
        instance_id = kwargs["InstanceIds"][0]
        checks = self.statuses.get(instance_id)
        if checks is None:
            return {"InstanceStatuses": []}
        system, instance = checks
        return {"InstanceStatuses": [{
            "InstanceId": instance_id,
            "SystemStatus": {"Status": system},
            "InstanceStatus": {"Status": instance},
        }]}

    def start_instances(self, **kwargs) -> dict:
        self.start_calls.append(kwargs)
        if self.start_error:
            raise self.start_error
        for item in self.instances:
            if item["InstanceId"] in kwargs["InstanceIds"]:
                item["State"]["Name"] = "pending"
        return {"StartingInstances": [{"InstanceId": kwargs["InstanceIds"][0],
                                       "CurrentState": {"Name": "pending"},
                                       "PreviousState": {"Name": "stopped"}}]}

    def set_state(self, instance_id: str, state: str, reason: str = "",
                  reason_code: str = "") -> None:
        for item in self.instances:
            if item["InstanceId"] == instance_id:
                item["State"]["Name"] = state
                item["StateTransitionReason"] = reason
                if reason_code:
                    item["StateReason"] = {"Code": reason_code}
                else:
                    item.pop("StateReason", None)


class FakeSSM:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = dict(values)
        self.calls: list[dict] = []
        self.error: Exception | None = None

    def get_parameter(self, **kwargs) -> dict:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        if not kwargs.get("WithDecryption"):
            raise AssertionError("SecureString must be read with decryption")
        if kwargs["Name"] not in self.values:
            raise client_error("ParameterNotFound", "not found")
        return {"Parameter": {"Name": kwargs["Name"], "Type": "SecureString",
                              "Value": self.values[kwargs["Name"]]}}


class FakeRoute53:
    """Only the two calls the publisher role allows. No list or read of the zone exists."""

    def __init__(self) -> None:
        self.changes: list[dict] = []
        self.get_change_calls: list[str] = []
        self.status = "PENDING"
        self.change_error: Exception | None = None
        self.get_error: Exception | None = None

    def change_resource_record_sets(self, **kwargs) -> dict:
        if self.change_error:
            raise self.change_error
        self.changes.append(kwargs)
        return {"ChangeInfo": {"Id": f"/change/C{len(self.changes)}", "Status": "PENDING"}}

    def get_change(self, **kwargs) -> dict:
        if self.get_error:
            raise self.get_error
        self.get_change_calls.append(kwargs["Id"])
        return {"ChangeInfo": {"Id": kwargs["Id"], "Status": self.status}}


class FakeMeshRunner:
    """Replaces subprocess.run for the mesh client binary."""

    def __init__(self) -> None:
        self.whois: dict[str, dict] = {}
        self.self_ip = "100.64.0.10"
        self.peers: list[dict] = []
        self.fail: Exception | None = None
        self.calls: list[list[str]] = []

    def add_user(self, address: str, login: str, node: str) -> None:
        self.whois[address] = {
            "Node": {"Name": f"{node}.tailnet.example.com.", "ComputedName": node},
            "UserProfile": {"LoginName": login, "DisplayName": login},
        }

    def __call__(self, command, **kwargs) -> subprocess.CompletedProcess:
        self.calls.append(list(command))
        assert kwargs.get("timeout"), "mesh calls must have a timeout"
        if self.fail:
            raise self.fail
        verb = command[1]
        if verb == "whois":
            document = self.whois.get(command[-1])
            if document is None:
                return subprocess.CompletedProcess(command, 1, "", "no match for IP")
            return subprocess.CompletedProcess(command, 0, json.dumps(document), "")
        if verb == "ip":
            return subprocess.CompletedProcess(command, 0, self.self_ip + "\n", "")
        if verb == "status":
            document = {"Peer": {f"nodekey:{index}": peer for index, peer in
                                 enumerate(self.peers)}}
            return subprocess.CompletedProcess(command, 0, json.dumps(document), "")
        raise AssertionError(f"unexpected mesh command {command}")
