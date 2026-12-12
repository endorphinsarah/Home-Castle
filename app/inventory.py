"""Parse nmap XML / ARP output into a normalized, sanitized inventory, and diff two inventories."""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import xml.etree.ElementTree as ET

_SAFE = re.compile(r"[^A-Za-z0-9 ._:/()+,@\-]")


def clean(value, maxlen: int = 64):
    """Device-supplied strings are untrusted (they can carry prompt-injection text). Keep a tiny safe alphabet."""
    if value is None:
        return None
    s = _SAFE.sub("?", str(value))[:maxlen].strip()
    return s or None


def norm_mac(mac):
    if not mac:
        return None
    return str(mac).strip().lower().replace("-", ":")


def parse_nmap_xml(path) -> list[dict]:
    root = ET.parse(path).getroot()
    hosts = []
    for h in root.findall("host"):
        state = (h.find("status").get("state") if h.find("status") is not None else "unknown")
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac = norm_mac(a.get("addr"))
                vendor = clean(a.get("vendor"))
        if not ip:
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        hn = h.find("hostnames/hostname")
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")), "proto": clean(p.get("protocol"), 8),
                "service": clean(svc.get("name"), 32) if svc is not None else None,
                "product": clean(svc.get("product"), 48) if svc is not None else None,
            })
        hosts.append({"ip": ip, "mac": mac, "vendor": vendor, "hostname": clean(hn.get("name")) if hn is not None else None,
                      "state": state, "ports": ports})
    return hosts


_ARP = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)", re.M)


def parse_arp_table(text: str, net) -> list[dict]:
    """Parse 'arp -a' output. Only entries inside net, not broadcast/multicast, not static multicast MACs."""
    rows = []
    for ip, mac, kind in _ARP.findall(text or ""):
        m = norm_mac(mac)
        if m in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or m.startswith("01:00:5e"):
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr not in net or addr == net.broadcast_address:
            continue
        rows.append({"ip": ip, "mac": m})
    return rows


def _key(d):
    return "mac:" + d["mac"] if d.get("mac") else "ip:" + d["ip"]


def build_inventory(run_id, cidr, discovery, ports, arp, local_ips, known, previous, now=None):
    now = now or dt.datetime.now().astimezone().isoformat()
    devs: dict[str, dict] = {}
    for h in discovery:
        if h["state"] != "up":
            continue
        devs[_key(h)] = {"ip": h["ip"], "mac": h["mac"], "vendor": h["vendor"], "hostname": h["hostname"],
                         "sources": ["nmap-sn"], "status": "up", "open_ports": []}
    for a in arp:
        hit = [d for d in devs.values() if d["ip"] == a["ip"]]
        if hit:
            if not hit[0]["mac"]:
                hit[0]["mac"] = a["mac"]
            hit[0]["sources"].append("arp-cache")
        else:
            devs[_key(a)] = {"ip": a["ip"], "mac": a["mac"], "vendor": None, "hostname": None,
                             "sources": ["arp-cache"], "status": "arp_cache_only", "open_ports": []}
    for ph in ports:
        for d in devs.values():
            if d["ip"] == ph["ip"]:
                d["open_ports"] = ph["ports"]
                d["sources"].append("nmap-ports")
                d["hostname"] = d["hostname"] or ph["hostname"]
    prev = {}
    if previous:
        for pd in previous.get("devices", []):
            prev[_key(pd)] = pd
    out = []
    for k, d in sorted(devs.items(), key=lambda kv: ipaddress.ip_address(kv[1]["ip"])):
        d["is_this_pc"] = d["ip"] in set(local_ips)
        d["label"] = clean((known or {}).get(d["mac"] or ""), 48) if d.get("mac") else None
        d["first_seen"] = prev[k].get("first_seen", now) if k in prev else now
        d["last_seen"] = now
        d["sources"] = list(dict.fromkeys(d["sources"]))
        out.append(d)
    return {"schema_version": 1, "run_id": run_id, "created_at": now, "subnet": cidr,
            "port_data_present": bool(ports), "device_count": len(out), "devices": out}


def plain_summary(inv: dict, diff: dict | None, limited: bool = False) -> str:
    """Readable Stage 1 summary that does not need the model. Shown in chat and saved as summary.md."""
    devices = inv.get("devices") or []
    n = len(devices)
    subnet = inv.get("subnet") or "your network"
    lines = [f"I found {n} device{'s' if n != 1 else ''} on {subnet}."]
    if limited:
        lines.append("nmap is not installed, so this is only the address cache on this PC: devices this PC has talked to recently. No packets were sent. Install nmap from the official site for a full look.")
    if n == 0:
        lines.append("Nothing showed up. Install nmap and run the sweep, or use a device so this PC contacts it, then try again.")
    else:
        lines.append("Devices:")
        for d in devices[:40]:
            bits = [d.get("ip") or "?"]
            if d.get("is_this_pc"):
                bits.append("this PC")
            label = d.get("label") or d.get("hostname") or d.get("vendor")
            if label:
                bits.append(str(label))
            if d.get("status") == "arp_cache_only":
                bits.append("seen in the address cache")
            ports = d.get("open_ports") or []
            if ports:
                bits.append("open ports " + ", ".join(str(p.get("port")) for p in ports[:8]))
            lines.append("- " + " - ".join(bits))
        if n > 40:
            lines.append(f"- and {n - 40} more")
    if diff and diff.get("has_previous"):
        lines.append(f"Since the last run: {len(diff.get('new') or [])} new, {len(diff.get('missing') or [])} missing.")
    else:
        lines.append("This is the first run, so there is nothing earlier to compare.")
    lines.append("Nothing on your router or devices was changed.")
    return "\n".join(lines)


def diff_inventory(cur, prev):
    if not prev:
        return {"has_previous": False, "previous_run_id": None, "new": [], "missing": [], "port_changes": [], "ip_changes": []}
    c = {_key(d): d for d in cur["devices"]}
    p = {_key(d): d for d in prev["devices"]}
    res = {"has_previous": True, "previous_run_id": prev.get("run_id"), "new": [], "missing": [], "port_changes": [], "ip_changes": []}
    for k, d in c.items():
        if k not in p:
            res["new"].append({"ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"]})
            continue
        o = p[k]
        if o["ip"] != d["ip"]:
            res["ip_changes"].append({"mac": d["mac"], "was": o["ip"], "now": d["ip"]})
        if cur.get("port_data_present") and prev.get("port_data_present"):
            cp = {f"{x['proto']}/{x['port']}" for x in d["open_ports"]}
            pp = {f"{x['proto']}/{x['port']}" for x in o["open_ports"]}
            if cp != pp:
                res["port_changes"].append({"ip": d["ip"], "mac": d["mac"], "opened": sorted(cp - pp), "closed": sorted(pp - cp)})
    for k, d in p.items():
        if k not in c:
            res["missing"].append({"ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"]})
    return res
