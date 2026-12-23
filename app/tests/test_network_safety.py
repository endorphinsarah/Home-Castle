"""Regression tests for verified network-safety and hidden-subprocess hardening."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path

import pytest

import netident as ni
import netinfo
import scanner as sc
import winproc
from scope import ScopeError, parse_locked_network, require_targets

CAND = {"alias": "Wi-Fi", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}
ARP = "  192.168.1.1  aa-bb-cc-00-00-01  dynamic\n"
NETSH_CONNECTED = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : HomeWifi
    BSSID                  : aa:bb:cc:dd:ee:ff
"""


def test_netsh_ssid_requires_connected_state():
    assert ni.parse_netsh_ssid(NETSH_CONNECTED) == "HomeWifi"
    assert ni.parse_netsh_ssid("    SSID                   : CoffeeShop\n") is None
    assert ni.parse_netsh_ssid("    Status                 : disconnected\n    SSID                   : CoffeeShop\n") is None
    assert ni.parse_netsh_ssid(NETSH_CONNECTED.replace("connected", "disconnected")) is None


def test_vpn_check_is_unknown_off_windows(monkeypatch):
    monkeypatch.setattr(ni, "IS_WIN", False)
    assert ni.vpn_active() is None


def test_missing_gateway_ip_is_unknown_not_a_match(tmp_path):
    hn = ni.HomeNetwork(tmp_path / "home.json")
    hn.save(ni.identity(CAND, "HomeWifi", ""))  # no ARP, so no saved router hardware address
    cur = ni.identity({**CAND, "gateway": None}, "HomeWifi", "")
    res = hn.check(cur)
    assert res["status"] == "unknown"
    assert "router" in " ".join(res["reasons"])


def test_pinned_ssid_survives_unrecognized_adapter_name(tmp_path):
    hn = ni.HomeNetwork(tmp_path / "home.json")
    hn.save(ni.identity(CAND, "HomeWifi", ARP))
    cur = ni.identity({"alias": "Network", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}, "CoffeeShop", ARP)
    assert cur["ssid"] == "CoffeeShop"
    res = hn.check(cur)
    assert res["status"] == "mismatch"
    assert "CoffeeShop" in res["reasons"][0]
    unread = hn.check(ni.identity({"alias": "Network", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}, None, ARP))
    assert unread["status"] == "unknown"


def test_wired_ethernet_can_skip_ssid_when_router_matches(tmp_path):
    hn = ni.HomeNetwork(tmp_path / "home.json")
    hn.save(ni.identity(CAND, "HomeWifi", ARP))
    wired = ni.identity({"alias": "Ethernet", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}, "HomeWifi", ARP)
    assert wired["ssid"] is None and wired["wifi"] is False
    assert hn.check(wired)["status"] == "match"


def test_saved_home_network_rejects_public_or_stripped_lock(tmp_path):
    path = tmp_path / "home.json"
    path.write_text(json.dumps({"cidr": "0.0.0.0/0", "ssid": "HomeWifi", "gateway_ip": "192.168.1.1"}), encoding="utf-8")
    hn = ni.HomeNetwork(path)
    assert hn.load() is None
    cur = ni.identity(CAND, "HomeWifi", ARP)
    assert hn.check(cur)["status"] == "unknown"

    path.write_text(json.dumps({"cidr": "8.8.8.0/24", "gateway_ip": "8.8.8.8"}), encoding="utf-8")
    assert hn.load() is None
    assert hn.check(cur)["status"] == "unknown"

    path.write_text(json.dumps({"cidr": "192.168.1.0/24"}), encoding="utf-8")
    assert hn.load() is None
    assert hn.check(ni.identity(CAND, "CoffeeShop", ARP))["status"] == "unknown"

    path.write_text("{not json", encoding="utf-8")
    assert hn.check(cur)["status"] == "unknown"


def test_detect_subnets_skips_non_dict_rows_and_nonzero_exit(monkeypatch):
    monkeypatch.setattr(netinfo, "IS_WIN", True)

    class Mixed:
        stdout = json.dumps(["oops", {"alias": "Wi-Fi", "ip": "192.168.1.20", "prefix": 24, "gateway": "192.168.1.1"}])
        returncode = 0

    rows = netinfo.detect_subnets(run=lambda *a, **k: Mixed())
    assert len(rows) == 1 and rows[0]["ip"] == "192.168.1.20"

    class Failed:
        stdout = json.dumps([{"alias": "Wi-Fi", "ip": "192.168.1.20", "prefix": 24, "gateway": "192.168.1.1"}])
        returncode = 1

    assert netinfo.detect_subnets(run=lambda *a, **k: Failed()) == []


def test_detect_subnets_failure_still_returns_empty_list(monkeypatch):
    monkeypatch.setattr(netinfo, "IS_WIN", True)

    def boom(*a, **k):
        raise TimeoutError("slow")

    assert netinfo.detect_subnets(run=boom) == []


def test_missing_alias_stays_none_not_literal_none(monkeypatch):
    monkeypatch.setattr(netinfo, "IS_WIN", True)

    class CP:
        stdout = json.dumps([{"ip": "192.168.1.20", "prefix": 24, "gateway": "192.168.1.1"}])
        returncode = 0

    rows = netinfo.detect_subnets(run=lambda *a, **k: CP())
    assert rows[0]["alias"] is None


def test_local_ipv4s_keeps_only_private_home_addresses(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.20", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.1.1", 0)),
    ])
    ips = netinfo.local_ipv4s([{"ip": "192.168.1.20"}, {"ip": "10.0.0.5"}, {"ip": "not-an-ip"}])
    assert ips == ["10.0.0.5", "192.168.1.20"]
    assert "127.0.0.1" not in ips and "8.8.8.8" not in ips and "169.254.1.1" not in ips


def test_allow_loopback_cannot_leave_locked_subnet_or_scan_public():
    net = parse_locked_network("192.168.1.0/24")
    with pytest.raises(ScopeError):
        sc.scan_ports(net, ["10.0.0.1"], ports=(9,), allow_loopback=True)
    with pytest.raises(ScopeError):
        sc.scan_ports(None, ["8.8.8.8"], ports=(9,), allow_loopback=True)
    with pytest.raises(ScopeError):
        sc.scan_ports(None, ["192.168.1.20"], ports=(9,), allow_loopback=True)
    with pytest.raises(ScopeError):
        require_targets(net, ["10.0.0.1"])


def test_malformed_loopback_target_raises_scope_error():
    with pytest.raises(ScopeError):
        asyncio.run(sc.tcp_connect("not-an-ip", 80, allow_loopback=True))
    with pytest.raises(ScopeError):
        asyncio.run(sc.grab_banner("not-an-ip", 80, allow_loopback=True))
    with pytest.raises(ScopeError):
        sc.scan_ports(None, ["not-an-ip"], ports=(9,), allow_loopback=True)


def test_discover_skips_malformed_local_ips():
    hosts = sc.discover(parse_locked_network("192.168.1.0/24"), arp_rows=[], local_ips=["not-an-ip", "192.168.1.20"],
                        sendarp_fn=lambda ip: None, resolve_names=False, hints=False, tcp_fallback=False)
    assert {h["ip"] for h in hosts} == {"192.168.1.20"}


def test_scan_ports_cancels_pending_tasks_after_probe_error(monkeypatch):
    started = []
    cancelled = []

    async def boom(ip, port, timeout=0.35, allow_loopback=False):
        started.append((ip, port))
        if port == 9:
            raise RuntimeError("probe failed")
        try:
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            cancelled.append((ip, port))
            raise
        return False

    monkeypatch.setattr(sc, "tcp_connect", boom)
    with pytest.raises(RuntimeError, match="probe failed"):
        sc.scan_ports(None, ["127.0.0.1"], ports=(9, 11, 13), allow_loopback=True)
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline and len(cancelled) < 2:
        time.sleep(0.02)
    assert cancelled, "pending port probes should be cancelled after a task error"


def test_discovery_multicast_binds_home_ip_only(monkeypatch):
    binds = []

    class FakeSock:
        def setsockopt(self, *a, **k):
            return None

        def settimeout(self, *a, **k):
            return None

        def bind(self, addr):
            binds.append(addr)

        def sendto(self, *a, **k):
            return None

        def recvfrom(self, *a, **k):
            raise socket.timeout()

        def close(self):
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    assert sc.ssdp_hints(timeout=0.01) == {}
    assert binds == []
    sc.ssdp_hints(timeout=0.01, bind_ip="192.168.1.20")
    sc.mdns_hints(timeout=0.01, bind_ip="192.168.1.20")
    assert binds == [("192.168.1.20", 0), ("192.168.1.20", 0)]
    with pytest.raises(ScopeError):
        sc.require_rfc1918_ip("8.8.8.8")
    assert sc._udp_collect(b"x", ("239.255.255.250", 1900), 0.01, bind_ip="8.8.8.8") == []


def test_windows_helpers_ignore_planted_systemroot(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Temp\Evil")
    monkeypatch.setenv("WINDIR", r"C:\Temp\Evil")
    ps = winproc.powershell_exe()
    kill = winproc.taskkill_exe()
    assert "Temp\\Evil" not in ps and "Temp/Evil" not in ps
    assert "Temp\\Evil" not in kill and "Temp/Evil" not in kill
    assert "System32" in ps and ps.lower().endswith("powershell.exe")
    assert "System32" in kill and kill.lower().endswith("taskkill.exe")


def test_powershell_argv_rejects_empty_or_nul_command():
    argv = winproc.powershell_argv("Get-Date")
    assert argv[-2:] == ["-Command", "Get-Date"]
    for bad in ("", "   ", "Get-Date\x00calc", None, 5):
        with pytest.raises(ValueError):
            winproc.powershell_argv(bad)


def test_hidden_kwargs_do_not_mutate_caller_startupinfo(monkeypatch):
    monkeypatch.setattr(winproc.os, "name", "nt")
    si = winproc._StartupInfo()
    before = (si.dwFlags, si.wShowWindow)
    kw = winproc.hidden_subprocess_kwargs(startupinfo=si)
    assert (si.dwFlags, si.wShowWindow) == before
    assert kw["startupinfo"] is not si
    assert kw["startupinfo"].dwFlags & winproc.STARTF_USESHOWWINDOW
    assert kw["startupinfo"].wShowWindow == winproc.SW_HIDE


def test_winproc_forces_no_shell_and_strips_new_console(monkeypatch):
    monkeypatch.setattr(winproc.os, "name", "nt")
    seen = {}

    def fake_run(*args, **kwargs):
        seen.update(kwargs)

        class CP:
            returncode = 0
            stdout = ""
            stderr = ""
        return CP()

    monkeypatch.setattr(winproc.subprocess, "run", fake_run)
    winproc.run(["echo", "ok"], shell=True, creationflags=winproc.CREATE_NEW_CONSOLE)
    assert seen.get("shell") is False
    assert seen["creationflags"] & winproc.CREATE_NO_WINDOW
    assert not (seen["creationflags"] & winproc.CREATE_NEW_CONSOLE)
