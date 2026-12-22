"""CIDR / target scope rules. Pure functions, no I/O. The only place that decides what may be scanned."""
from __future__ import annotations

import ipaddress

RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class ScopeError(ValueError):
    """Raised when a subnet or target is outside what this tool may touch."""


def parse_locked_network(text: str, min_prefix: int = 22, max_prefix: int = 30) -> ipaddress.IPv4Network:
    """Strict parse of an IPv4 CIDR. Must be canonical (no host bits), fully inside RFC1918, and a sane size."""
    if not isinstance(text, str):
        raise ScopeError("Subnet must be text like 192.168.1.0/24.")
    t = text.strip()
    if not t or "/" not in t or any(c.isspace() for c in t):
        raise ScopeError(f"'{text}' is not a CIDR like 192.168.1.0/24.")
    try:
        net = ipaddress.ip_network(t, strict=True)
    except ValueError as e:
        raise ScopeError(f"'{text}' is not a valid canonical IPv4 network ({e}).") from None
    if net.version != 4:
        raise ScopeError("Only IPv4 home networks are supported.")
    if not any(net.subnet_of(block) for block in RFC1918):
        raise ScopeError(f"{net} is not inside private RFC1918 space (10/8, 172.16/12, 192.168/16). Public addresses are never scanned.")
    if net.prefixlen < min_prefix:
        raise ScopeError(f"/{net.prefixlen} is larger than the allowed /{min_prefix}.")
    if net.prefixlen > max_prefix:
        raise ScopeError(f"/{net.prefixlen} is smaller than the allowed /{max_prefix}.")
    return net


def require_targets(net: ipaddress.IPv4Network, ips) -> list[str]:
    """Every target must be a single IPv4 address inside net. Returns the cleaned list or raises."""
    out: list[str] = []
    for raw in ips:
        try:
            ip = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            raise ScopeError(f"Target '{raw}' is not an IP address.") from None
        if ip.version != 4 or ip not in net:
            raise ScopeError(f"Target {ip} is outside {net}.")
        out.append(str(ip))
    return out
