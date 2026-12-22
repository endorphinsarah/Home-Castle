import asyncio
import ipaddress
import socket
import threading

import pytest

import scanner as sc
from scope import ScopeError, parse_locked_network


def test_rfc1918_enforcement_refuses_public_and_loopback_in_production_paths():
    with pytest.raises(ScopeError):
        sc.require_rfc1918_net("8.8.8.0/24")
    with pytest.raises(ScopeError):
        sc.require_rfc1918_ip("8.8.8.8")
    with pytest.raises(ScopeError):
        sc.require_rfc1918_ip("127.0.0.1")
    net = parse_locked_network("192.168.1.0/24")
    with pytest.raises(ScopeError):
        sc.scan_ports(net, ["8.8.8.8"])
    with pytest.raises(ScopeError):
        sc.discover("1.1.1.0/24", hints=False, resolve_names=False)


def test_discovery_is_capped_to_slash_24_around_local_ip():
    net = ipaddress.ip_network("10.0.0.0/22")
    capped = sc.capped_discovery_net(net, "10.0.1.20")
    assert str(capped) == "10.0.1.0/24"
    assert sc.capped_discovery_net(parse_locked_network("192.168.1.0/24"), "192.168.1.20").prefixlen == 24


def test_sendarp_parsing_and_mocked_sweep():
    mac = bytes([0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01])
    assert sc.parse_sendarp_result(0, mac, 6) == "aa:bb:cc:00:00:01"
    assert sc.parse_sendarp_result(1, mac, 6) is None
    assert sc.parse_sendarp_result(0, mac, 3) is None
    assert sc.format_mac("AA-BB-CC-00-00-01") == "aa:bb:cc:00:00:01"
    assert sc.format_mac("ff:ff:ff:ff:ff:ff") is None

    def fake(ip):
        return "aa:bb:cc:00:00:01" if ip == "192.168.1.1" else None

    found = sc.sweep_sendarp(["192.168.1.1", "192.168.1.2"], sendarp_fn=fake)
    assert found == {"192.168.1.1": "aa:bb:cc:00:00:01"}
    hosts = sc.discover(parse_locked_network("192.168.1.0/24"), arp_rows=[], local_ips=["192.168.1.20"],
                        sendarp_fn=fake, resolve_names=False, hints=False, tcp_fallback=False)
    ips = {h["ip"] for h in hosts}
    assert "192.168.1.1" in ips and "192.168.1.20" in ips
    assert next(h["mac"] for h in hosts if h["ip"] == "192.168.1.1") == "aa:bb:cc:00:00:01"


def test_async_port_scan_against_local_loopback_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(b"hello-home-castle\r\n")
            except OSError:
                pass
            conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        assert asyncio.run(sc.tcp_connect("127.0.0.1", port, allow_loopback=True)) is True
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        rows = sc.scan_ports(None, ["127.0.0.1"], ports=(port, closed_port), allow_loopback=True)
        open_ports = {p["port"] for p in rows[0]["ports"]}
        assert port in open_ports and closed_port not in open_ports
        banner = asyncio.run(sc.grab_banner("127.0.0.1", port, allow_loopback=True))
        assert banner and "hello-home-castle" in banner
    finally:
        stop.set()
        srv.close()
        t.join(timeout=1)


def test_cancel_stops_sendarp_sweep():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(sc.ScanCancelled):
        sc.sweep_sendarp(["192.168.1.1"], cancel=cancel, sendarp_fn=lambda ip: "aa:bb:cc:00:00:01")
