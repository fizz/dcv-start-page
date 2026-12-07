import subprocess

import pytest
from fakes import FakeMeshRunner

from dcv_start_page.tailnet import MeshClient, MeshError, in_mesh_range, select_peer

PEER = {"DNSName": "desktop.tailnet.example.com.", "HostName": "desktop-host",
        "Online": True, "TailscaleIPs": ["100.64.0.30", "fd7a:115c:a1e0::30"]}


def test_select_peer_by_dns_label_case_insensitive():
    assert select_peer([PEER], "DESKTOP") == "100.64.0.30"


def test_select_peer_by_host_name():
    assert select_peer([PEER], "desktop-host") == "100.64.0.30"


def test_no_peer():
    with pytest.raises(MeshError, match="no mesh peer"):
        select_peer([PEER], "other")


def test_several_peers():
    with pytest.raises(MeshError, match="2 mesh peers"):
        select_peer([PEER, dict(PEER, TailscaleIPs=["100.64.0.31"])], "desktop")


def test_offline_peer():
    with pytest.raises(MeshError, match="offline"):
        select_peer([dict(PEER, Online=False)], "desktop")


def test_address_outside_the_range():
    with pytest.raises(MeshError, match="0 IPv4"):
        select_peer([dict(PEER, TailscaleIPs=["10.0.0.5"])], "desktop")


def test_several_addresses():
    with pytest.raises(MeshError, match="2 IPv4"):
        select_peer([dict(PEER, TailscaleIPs=["100.64.0.30", "100.64.0.31"])], "desktop")


def test_in_mesh_range():
    assert in_mesh_range("100.64.0.1")
    assert in_mesh_range("100.127.255.254")
    assert not in_mesh_range("100.128.0.1")
    assert not in_mesh_range("10.0.0.1")
    assert not in_mesh_range("fd7a:115c:a1e0::1")
    assert not in_mesh_range("not-an-ip")


def test_whois_identifies_the_user_and_node():
    runner = FakeMeshRunner()
    runner.add_user("100.64.0.20", "alice@example.com", "alice-laptop")
    identity = MeshClient("tailscale", runner=runner).whois("100.64.0.20")
    assert identity.user == "alice@example.com"
    assert identity.node == "alice-laptop"
    assert runner.calls == [["tailscale", "whois", "--json", "100.64.0.20"]]


def test_whois_unknown_address_is_unidentified():
    assert MeshClient("tailscale", runner=FakeMeshRunner()).whois("100.64.0.99") is None


def test_whois_timeout_is_unidentified():
    runner = FakeMeshRunner()
    runner.fail = subprocess.TimeoutExpired(["tailscale"], 10)
    assert MeshClient("tailscale", runner=runner).whois("100.64.0.20") is None


def test_whois_missing_binary_is_unidentified():
    runner = FakeMeshRunner()
    runner.fail = FileNotFoundError("tailscale")
    assert MeshClient("tailscale", runner=runner).whois("100.64.0.20") is None


def test_whois_tagged_device_is_unidentified():
    runner = FakeMeshRunner()
    runner.add_user("100.64.0.21", "tagged-devices", "build-server")
    assert MeshClient("tailscale", runner=runner).whois("100.64.0.21") is None


def test_whois_rejects_non_addresses_without_calling_the_binary():
    runner = FakeMeshRunner()
    assert MeshClient("tailscale", runner=runner).whois("--help") is None
    assert runner.calls == []


def test_self_ipv4_in_range():
    assert MeshClient("tailscale", runner=FakeMeshRunner()).self_ipv4() == "100.64.0.10"


def test_self_ipv4_outside_range_refused():
    runner = FakeMeshRunner()
    runner.self_ip = "192.168.1.10"
    with pytest.raises(MeshError, match="not in the mesh range"):
        MeshClient("tailscale", runner=runner).self_ipv4()
