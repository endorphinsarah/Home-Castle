"""Built-in read-only LAN discovery and TCP connect checks.

No nmap, no Npcap, no extra drivers, and no child processes. Every target must
sit inside the confirmed RFC1918 home subnet. The scanner never logs in, never
sends passwords, and never writes to a device.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from scope import RFC1918, ScopeError, require_targets

HOME_PORTS = (21, 22, 23, 53, 80, 139, 443, 445, 554, 631, 1883, 3389, 5000, 5900, 8000, 8080, 8443, 9100)
PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 139: "netbios-ssn",
    443: "https", 445: "microsoft-ds", 554: "rtsp", 631: "ipp", 1883: "mqtt",
    3389: "ms-wbt-server", 5000: "upnp", 5900: "vnc", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 9100: "jetdirect",
}
HTTP_PORTS = {80, 443, 631, 8000, 8080, 8443}
DISCOVERY_WORKERS = 32
PORT_CONCURRENCY = 64
CONNECT_TIMEOUT_S = 0.35
BANNER_TIMEOUT_S = 0.25
DNS_TIMEOUT_S = 0.4
HINT_TIMEOUT_S = 1.2


class ScanCancelled(Exception):
    """The user cancelled a built-in scan."""


def require_rfc1918_net(net) -> ipaddress.IPv4Network:
    """Refuse anything that is not a private IPv4 network."""
    if isinstance(net, str):
        try:
            net = ipaddress.ip_network(net, strict=False)
        except ValueError as e:
            raise ScopeError(f"'{net}' is not a valid IPv4 network ({e}).") from None
    if not isinstance(net, ipaddress.IPv4Network):
        raise ScopeError("Only IPv4 home networks can be scanned.")
    if not any(net.subnet_of(block) for block in RFC1918):
        raise ScopeError(f"{net} is not inside private RFC1918 space. Public addresses are never scanned.")
    return net


def require_rfc1918_ip(ip, net=None) -> str:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise ScopeError(f"Target '{ip}' is not an IP address.") from None
    if addr.version != 4 or not any(addr in block for block in RFC1918):
        raise ScopeError(f"Target {addr} is not a private home-network address.")
    if net is not None:
        net = require_rfc1918_net(net)
        if addr not in net:
            raise ScopeError(f"Target {addr} is outside {net}.")
    return str(addr)


def capped_discovery_net(net, local_ip: str | None = None) -> ipaddress.IPv4Network:
    """Scan the saved home subnet, capped to a /24 around the local IP when the subnet is larger."""
    net = require_rfc1918_net(net)
    if net.prefixlen >= 24:
        return net
    if local_ip:
        try:
            host = ipaddress.ip_address(local_ip)
            if host in net:
                capped = ipaddress.ip_network(f"{host}/24", strict=False)
                if capped.subnet_of(net) or net.supernet_of(capped):
                    # Keep only addresses that also belong to the locked subnet.
                    return capped if capped.subnet_of(net) else net
        except ValueError:
            pass
    # Fall back to the first /24 inside the locked subnet.
    return next(net.subnets(new_prefix=24))


def hosts_in(net) -> list[str]:
    net = require_rfc1918_net(net)
    return [str(h) for h in net.hosts()]


def format_mac(raw) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        hexed = "".join(c for c in raw.lower() if c in "0123456789abcdef")
        if len(hexed) != 12:
            return None
        parts = [hexed[i:i + 2] for i in range(0, 12, 2)]
    else:
        data = bytes(raw)
        if len(data) < 6:
            return None
        parts = [f"{b:02x}" for b in data[:6]]
    mac = ":".join(parts)
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or mac.startswith("01:00:5e"):
        return None
    return mac


def parse_sendarp_result(status: int, mac_buf, length: int) -> str | None:
    """Turn a SendARP return into a MAC string. status 0 means the host answered."""
    if int(status) != 0:
        return None
    n = max(0, min(int(length or 0), 8))
    if n < 6:
        return None
    return format_mac(bytes(mac_buf[:n]))


def _ipv4_to_sendarp_ulong(ip: str) -> int:
    """SendARP wants the IPv4 address as a ULONG in network byte order."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def send_arp(ip: str, sendarp_fn=None) -> str | None:
    """Ask Windows iphlpapi.SendARP for one IPv4 address. No admin rights, no Npcap."""
    ip = require_rfc1918_ip(ip)
    if sendarp_fn is not None:
        return format_mac(sendarp_fn(ip))
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    mac = (ctypes.c_ubyte * 8)()
    length = wintypes.ULONG(6)
    dest = _ipv4_to_sendarp_ulong(ip)
    status = iphlpapi.SendARP(wintypes.DWORD(dest), wintypes.DWORD(0), ctypes.byref(mac), ctypes.byref(length))
    return parse_sendarp_result(int(status), mac, int(length.value))


def _cancelled(cancel) -> bool:
    return bool(cancel is not None and cancel.is_set())


def sweep_sendarp(ips, *, workers: int = DISCOVERY_WORKERS, cancel=None, progress=None, sendarp_fn=None) -> dict[str, str]:
    """Parallel SendARP over a bounded thread pool. Returns {ip: mac} for hosts that answered."""
    found: dict[str, str] = {}
    todo = [require_rfc1918_ip(ip) for ip in ips]
    total = len(todo)
    done = 0
    lock = threading.Lock()

    def one(ip: str):
        if _cancelled(cancel):
            return ip, None
        try:
            return ip, send_arp(ip, sendarp_fn=sendarp_fn)
        except Exception:
            return ip, None

    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 64))) as pool:
        futures = [pool.submit(one, ip) for ip in todo]
        for fut in as_completed(futures):
            if _cancelled(cancel):
                for pending in futures:
                    pending.cancel()
                raise ScanCancelled()
            ip, mac = fut.result()
            done += 1
            if progress:
                progress("Looking for devices", done, total)
            if mac:
                with lock:
                    found[ip] = mac
    return found


def reverse_dns(ip: str, timeout: float = DNS_TIMEOUT_S) -> str | None:
    """Look up a local name without changing the process-wide socket timeout."""
    ip = require_rfc1918_ip(ip)
    box: list[str | None] = [None]

    def lookup():
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            name = (name or "").strip().rstrip(".")
            box[0] = name or None
        except (OSError, socket.herror, socket.gaierror, TimeoutError):
            box[0] = None

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    return box[0]


def _udp_collect(payload: bytes, dest: tuple[str, int], timeout: float, bind_port: int = 0, bind_ip: str | None = None) -> list[tuple[str, bytes]]:
    replies = []
    if not bind_ip:
        return replies
    try:
        bind_ip = require_rfc1918_ip(bind_ip)
    except ScopeError:
        return replies
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout)
        sock.bind((bind_ip, bind_port))
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
        except OSError:
            pass
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except OSError:
            pass
        sock.sendto(payload, dest)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                break
            replies.append((addr[0], data))
    except OSError:
        return replies
    finally:
        sock.close()
    return replies


def ssdp_hints(timeout: float = HINT_TIMEOUT_S, bind_ip: str | None = None) -> dict[str, str]:
    """Lightweight SSDP M-SEARCH. Read-only multicast on the LAN."""
    payload = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")
    out = {}
    for ip, data in _udp_collect(payload, ("239.255.255.250", 1900), timeout, bind_ip=bind_ip):
        try:
            require_rfc1918_ip(ip)
        except ScopeError:
            continue
        text = data.decode("utf-8", "replace")
        server = None
        for line in text.splitlines():
            if line.lower().startswith("server:"):
                server = line.split(":", 1)[1].strip()[:48]
                break
        out[ip] = server or "ssdp"
    return out


def mdns_hints(timeout: float = HINT_TIMEOUT_S, bind_ip: str | None = None) -> dict[str, str]:
    """Tiny mDNS PTR query for _services._dns-sd._udp.local. Best-effort only."""
    # Query for _services._dns-sd._udp.local PTR
    qname = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
    packet = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x0c\x00\x01"
    out = {}
    for ip, _data in _udp_collect(packet, ("224.0.0.251", 5353), timeout, bind_ip=bind_ip):
        try:
            require_rfc1918_ip(ip)
        except ScopeError:
            continue
        out[ip] = "mdns"
    return out


def netbios_hints(ips, timeout: float = 0.4) -> dict[str, str]:
    """Optional NetBIOS node-status query (UDP 137). Read-only."""
    # NBSTAT query for *
    header = b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    name = b" CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    payload = header + name
    out = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for ip in ips:
            try:
                ip = require_rfc1918_ip(ip)
                sock.sendto(payload, (ip, 137))
            except (OSError, ScopeError):
                continue
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(1024)
            except socket.timeout:
                break
            except OSError:
                break
            try:
                ip = require_rfc1918_ip(addr[0])
            except ScopeError:
                continue
            label = _parse_netbios_name(data)
            if label:
                out[ip] = label
    finally:
        sock.close()
    return out


def _parse_netbios_name(data: bytes) -> str | None:
    if len(data) < 57:
        return None
    try:
        count = data[56]
        off = 57
        for _ in range(min(count, 16)):
            raw = data[off:off + 15]
            flags = data[off + 15] if off + 15 < len(data) else 0
            off += 18
            if flags & 0x80:
                continue
            name = raw.decode("ascii", "ignore").strip()
            if name:
                return name[:32]
    except Exception:
        return None
    return None


def merge_arp_rows(arp_rows, net) -> dict[str, str]:
    net = require_rfc1918_net(net)
    out = {}
    for row in arp_rows or []:
        try:
            ip = require_rfc1918_ip(row.get("ip"), net)
        except (ScopeError, AttributeError):
            continue
        mac = format_mac(row.get("mac"))
        if mac:
            out[ip] = mac
    return out


def discover(net, *, arp_rows=None, local_ips=None, cancel=None, progress=None, sendarp_fn=None,
             resolve_names: bool = True, hints: bool = True, tcp_fallback: bool | None = None) -> list[dict]:
    """Find live devices on the locked RFC1918 home subnet."""
    net = require_rfc1918_net(net)
    local_ips = list(local_ips or [])
    local_ip = next((ip for ip in local_ips if _ip_in_net(ip, net)), None)
    scan_net = capped_discovery_net(net, local_ip)
    targets = [ip for ip in hosts_in(scan_net) if ipaddress.ip_address(ip) in net]
    if _cancelled(cancel):
        raise ScanCancelled()

    found: dict[str, dict] = {}
    use_sendarp = sendarp_fn is not None or sys.platform == "win32"
    if use_sendarp:
        macs = sweep_sendarp(targets, cancel=cancel, progress=progress, sendarp_fn=sendarp_fn)
        for ip, mac in macs.items():
            found[ip] = {"ip": ip, "mac": mac, "vendor": None, "hostname": None, "state": "up", "ports": [], "sources": ["sendarp"]}

    arp = merge_arp_rows(arp_rows, net)
    for ip, mac in arp.items():
        if ipaddress.ip_address(ip) not in scan_net and ipaddress.ip_address(ip) not in net:
            continue
        if ip in found:
            found[ip]["mac"] = found[ip]["mac"] or mac
            found[ip]["sources"] = list(dict.fromkeys(found[ip]["sources"] + ["arp-cache"]))
        else:
            found[ip] = {"ip": ip, "mac": mac, "vendor": None, "hostname": None, "state": "up", "ports": [], "sources": ["arp-cache"]}

    if tcp_fallback is None:
        tcp_fallback = not use_sendarp
    if tcp_fallback:
        missing = [ip for ip in targets if ip not in found]
        live = _tcp_ping(missing, cancel=cancel, progress=progress)
        for ip in live:
            found[ip] = {"ip": ip, "mac": None, "vendor": None, "hostname": None, "state": "up", "ports": [], "sources": ["tcp-ping"]}

    for ip in local_ips:
        try:
            ip = require_rfc1918_ip(ip, net)
        except ScopeError:
            continue
        if ip not in found:
            found[ip] = {"ip": ip, "mac": arp.get(ip), "vendor": None, "hostname": None, "state": "up", "ports": [], "sources": ["this-pc"]}

    hint_names = {}
    if hints and not _cancelled(cancel):
        try:
            hint_names.update(ssdp_hints(bind_ip=local_ip))
        except Exception:
            pass
        try:
            hint_names.update({k: v for k, v in mdns_hints(bind_ip=local_ip).items() if k not in hint_names})
        except Exception:
            pass
        try:
            hint_names.update({k: v for k, v in netbios_hints(list(found)).items() if k not in hint_names})
        except Exception:
            pass
        for ip, label in hint_names.items():
            if ip in found and not found[ip].get("hostname"):
                found[ip]["hostname"] = label
                found[ip]["sources"] = list(dict.fromkeys(found[ip]["sources"] + ["lan-hint"]))
            elif ip not in found:
                try:
                    require_rfc1918_ip(ip, net)
                except ScopeError:
                    continue
                found[ip] = {"ip": ip, "mac": arp.get(ip), "vendor": None, "hostname": label, "state": "up",
                             "ports": [], "sources": ["lan-hint"]}

    if resolve_names:
        total = len(found)
        for i, ip in enumerate(sorted(found, key=ipaddress.ip_address), 1):
            if _cancelled(cancel):
                raise ScanCancelled()
            if progress:
                progress("Looking up device names", i, total)
            if not found[ip].get("hostname"):
                found[ip]["hostname"] = reverse_dns(ip)

    return [found[ip] for ip in sorted(found, key=ipaddress.ip_address)]


def _tcp_ping(ips, cancel=None, progress=None) -> list[str]:
    live = []
    ports = (80, 443, 22, 445)
    total = max(1, len(ips))
    for i, ip in enumerate(ips, 1):
        if _cancelled(cancel):
            raise ScanCancelled()
        if progress:
            progress("Looking for devices", i, total)
        for port in ports:
            if _tcp_connect_sync(ip, port, CONNECT_TIMEOUT_S, allow_loopback=False):
                live.append(ip)
                break
    return live


def _ip_in_net(ip, net) -> bool:
    try:
        return ipaddress.ip_address(str(ip).strip()) in net
    except (ValueError, TypeError):
        return False


def _require_connect_target(ip, allow_loopback: bool = False) -> str:
    """Validate a connect target. Malformed input is always a ScopeError."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        raise ScopeError(f"Target '{ip}' is not an IP address.") from None
    if allow_loopback:
        if addr.is_loopback or (addr.version == 4 and any(addr in block for block in RFC1918)):
            return str(addr)
        raise ScopeError(f"Target {addr} is not allowed.")
    return require_rfc1918_ip(ip)


def _tcp_connect_sync(ip: str, port: int, timeout: float, allow_loopback: bool = False) -> bool:
    ip = _require_connect_target(ip, allow_loopback=allow_loopback)
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


async def tcp_connect(ip: str, port: int, timeout: float = CONNECT_TIMEOUT_S, allow_loopback: bool = False) -> bool:
    """Async TCP connect. Production callers keep allow_loopback=False so only RFC1918 is touched."""
    ip = _require_connect_target(ip, allow_loopback=allow_loopback)
    try:
        conn = asyncio.open_connection(ip, int(port))
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError, ConnectionError):
        return False


async def grab_banner(ip: str, port: int, timeout: float = BANNER_TIMEOUT_S, allow_loopback: bool = False) -> str | None:
    """Read a short banner after connect. Never sends credentials."""
    ip = _require_connect_target(ip, allow_loopback=allow_loopback)
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, int(port)), timeout=CONNECT_TIMEOUT_S)
        if int(port) in HTTP_PORTS and int(port) != 443 and int(port) != 8443:
            writer.write(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            await writer.drain()
        data = await asyncio.wait_for(reader.read(120), timeout=timeout)
        text = data.decode("utf-8", "replace").strip()
        return text[:80] or None
    except (OSError, asyncio.TimeoutError, ConnectionError):
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _scan_ports_async(hosts, ports, cancel=None, progress=None, allow_loopback=False) -> list[dict]:
    sem = asyncio.Semaphore(PORT_CONCURRENCY)
    results: dict[str, list[dict]] = {h: [] for h in hosts}
    total = max(1, len(hosts) * len(ports))
    done = 0
    lock = asyncio.Lock()

    async def one(ip, port):
        nonlocal done
        if _cancelled(cancel):
            raise ScanCancelled()
        async with sem:
            if _cancelled(cancel):
                raise ScanCancelled()
            open_ = await tcp_connect(ip, port, allow_loopback=allow_loopback)
            if _cancelled(cancel):
                raise ScanCancelled()
            banner = await grab_banner(ip, port, allow_loopback=allow_loopback) if open_ else None
        async with lock:
            done += 1
            if progress:
                progress("Checking common doors", done, total)
            if open_:
                results[ip].append({
                    "port": int(port), "proto": "tcp",
                    "service": PORT_SERVICES.get(int(port)),
                    "product": banner,
                })

    tasks = [asyncio.create_task(one(ip, port)) for ip in hosts for port in ports]
    try:
        pending = set(tasks)
        while pending:
            if _cancelled(cancel):
                for task in pending:
                    task.cancel()
                raise ScanCancelled()
            done_now, pending = await asyncio.wait(pending, timeout=0.1)
            for task in done_now:
                if task.cancelled():
                    raise ScanCancelled()
                exc = task.exception()
                if exc:
                    raise exc
    except ScanCancelled:
        for task in tasks:
            task.cancel()
        raise
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        raise ScanCancelled() from None
    except Exception:
        for task in tasks:
            task.cancel()
        raise
    out = []
    for ip in hosts:
        out.append({"ip": ip, "mac": None, "vendor": None, "hostname": None, "state": "up",
                    "ports": sorted(results[ip], key=lambda p: p["port"])})
    return out


def scan_ports(net, hosts, ports=HOME_PORTS, cancel=None, progress=None, allow_loopback: bool = False) -> list[dict]:
    """TCP connect + short banner read on common home ports. RFC1918 and locked subnet only."""
    if not allow_loopback:
        net = require_rfc1918_net(net)
        hosts = require_targets(net, hosts)
    else:
        locked = None
        if net is not None:
            locked = require_rfc1918_net(net)
        cleaned = []
        for raw in hosts:
            try:
                addr = ipaddress.ip_address(str(raw).strip())
            except (ValueError, TypeError):
                raise ScopeError(f"Target '{raw}' is not an IP address.") from None
            if addr.is_loopback:
                cleaned.append(str(addr))
                continue
            if locked is None:
                raise ScopeError(f"Target {addr} is outside the locked home network.")
            cleaned.extend(require_targets(locked, [str(addr)]))
        hosts = cleaned
    ports = [int(p) for p in ports]
    if any(p < 1 or p > 65535 for p in ports):
        raise ScopeError("Port numbers must be between 1 and 65535.")
    if _cancelled(cancel):
        raise ScanCancelled()
    return asyncio.run(_scan_ports_async(hosts, ports, cancel=cancel, progress=progress, allow_loopback=allow_loopback))


def check_one_port(net, ip, port, cancel=None, allow_loopback: bool = False) -> dict:
    rows = scan_ports(net, [ip], ports=(int(port),), cancel=cancel, allow_loopback=allow_loopback)
    open_ports = rows[0]["ports"] if rows else []
    return {"ip": str(ip), "port": int(port), "open": bool(open_ports), "ports": open_ports}


class BuiltinScanner:
    """Default in-process scanner used by the backend after the human clicks Approve."""

    def discover(self, net, cancel=None, progress=None, arp_rows=None, local_ips=None):
        return discover(net, arp_rows=arp_rows, local_ips=local_ips, cancel=cancel, progress=progress)

    def scan_ports(self, net, hosts, cancel=None, progress=None):
        return scan_ports(net, hosts, cancel=cancel, progress=progress)

    def check_port(self, net, ip, port, cancel=None):
        return check_one_port(net, ip, port, cancel=cancel)
