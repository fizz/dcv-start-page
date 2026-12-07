"""Mesh VPN (Tailscale or Headscale) lookups through the local mesh client binary."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

CGNAT_RANGE = ipaddress.ip_network("100.64.0.0/10")
TOOL_TIMEOUT = 10.0
# Devices owned by tags rather than a person cannot attribute a start to a named person.
UNATTRIBUTABLE_USERS = {"", "tagged-devices"}


class MeshError(Exception):
    pass


@dataclass(frozen=True)
class MeshIdentity:
    user: str
    node: str


def in_mesh_range(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.version == 4 and parsed in CGNAT_RANGE


def _first_label(name: str) -> str:
    return (name or "").rstrip(".").split(".", 1)[0]


Runner = Callable[..., subprocess.CompletedProcess]


class MeshClient:
    def __init__(self, binary: str, timeout: float = TOOL_TIMEOUT,
                 runner: Runner | None = None) -> None:
        self.binary = binary
        self.timeout = timeout
        self.runner = runner

    def _run(self, *arguments: str) -> str:
        try:
            runner = self.runner or subprocess.run
            completed = runner(
                [self.binary, *arguments],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise MeshError(f"{arguments[0]}: {error}") from error
        if completed.returncode != 0:
            message = (completed.stderr or "").strip()[:200]
            raise MeshError(f"{arguments[0]} exited {completed.returncode}: {message}")
        return completed.stdout

    def whois(self, address: str) -> MeshIdentity | None:
        """Identify the caller at this peer address. Any failure gives None (unidentified)."""
        try:
            ipaddress.ip_address(address)
        except ValueError:
            return None
        try:
            document = json.loads(self._run("whois", "--json", address))
        except (MeshError, ValueError):
            return None
        if not isinstance(document, dict):
            return None
        profile = document.get("UserProfile") or {}
        node = document.get("Node") or {}
        user = str(profile.get("LoginName") or "").strip()
        if user in UNATTRIBUTABLE_USERS:
            return None
        node_name = (
            node.get("ComputedName")
            or _first_label(str(node.get("Name") or ""))
            or (node.get("Hostinfo") or {}).get("Hostname")
            or ""
        )
        return MeshIdentity(user=user, node=str(node_name))

    def self_ipv4(self) -> str:
        output = self._run("ip", "-4").strip().splitlines()
        if not output:
            raise MeshError("the mesh client reported no IPv4 address")
        address = output[0].strip()
        if not in_mesh_range(address):
            raise MeshError(f"{address!r} is not in the mesh range {CGNAT_RANGE}")
        return address

    def peers(self) -> list[dict]:
        try:
            document = json.loads(self._run("status", "--json"))
        except ValueError as error:
            raise MeshError(f"status: unreadable JSON: {error}") from error
        peer_map = document.get("Peer") if isinstance(document, dict) else None
        return list((peer_map or {}).values())


def select_peer(peers: list[dict], node_name: str) -> str:
    """Return the one mesh IPv4 address of the peer named node_name, or raise MeshError."""
    wanted = node_name.strip().lower()
    matches = [
        peer for peer in peers
        if _first_label(str(peer.get("DNSName") or "")).lower() == wanted
        or str(peer.get("HostName") or "").lower() == wanted
    ]
    if not matches:
        raise MeshError(f"no mesh peer is named {node_name!r}")
    if len(matches) > 1:
        raise MeshError(
            f"{len(matches)} mesh peers are named {node_name!r}; exactly one is required"
        )
    peer = matches[0]
    if not peer.get("Online"):
        raise MeshError(f"mesh peer {node_name!r} is offline")
    addresses = [str(item) for item in (peer.get("TailscaleIPs") or []) if in_mesh_range(str(item))]
    if len(addresses) != 1:
        raise MeshError(
            f"mesh peer {node_name!r} has {len(addresses)} IPv4 addresses in {CGNAT_RANGE}; "
            "exactly one is required"
        )
    return addresses[0]
