"""Read-only facts about this PC: adapter subnets, ARP cache, and hardware."""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import sys

import ipaddress

import winproc
from scope import RFC1918

IS_WIN = sys.platform == "win32"

_PS_SUBNETS = (
    "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } | "
    "ForEach-Object { $c = $_; $c.IPv4Address | ForEach-Object { [pscustomobject]@{ alias = $c.InterfaceAlias; ip = $_.IPAddress; "
    "prefix = $_.PrefixLength; gateway = $c.IPv4DefaultGateway.NextHop } } } | ConvertTo-Json -Compress"
)


def detect_subnets(run=winproc.run) -> list[dict]:
    """Active adapters with an IPv4 default gateway. Fixed command, no user input. Windows only (else [])."""
    if not IS_WIN:
        return []
    try:
        cp = run(winproc.powershell_argv(_PS_SUBNETS),
                 capture_output=True, text=True, timeout=30, shell=False)
        if getattr(cp, "returncode", 0):
            raise RuntimeError(f"subnet detect exited with code {cp.returncode}")
        data = json.loads(cp.stdout or "[]")
    except Exception as e:
        try:
            import diaglog
            diaglog.log("ERROR", "subnet_detect_failed", error=str(e)[:300])
        except Exception:
            pass
        return []
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    out = []
    for i, d in enumerate(data):
        if not isinstance(d, dict):
            continue
        try:
            iface = ipaddress.ip_interface(f"{d['ip']}/{d['prefix']}")
        except (KeyError, ValueError, TypeError):
            continue
        gw = d.get("gateway")
        if isinstance(gw, list):
            gw = gw[0] if gw else None
        if isinstance(gw, dict):
            gw = gw.get("NextHop") or gw.get("nextHop")
        gw = str(gw).strip() if gw else None
        alias = d.get("alias")
        alias = str(alias).strip() if alias not in (None, "") else None
        out.append({"index": i, "alias": alias, "ip": str(iface.ip), "prefix": iface.network.prefixlen,
                    "gateway": gw or None, "cidr": str(iface.network)})
    return out


def read_arp_text(run=winproc.run) -> str:
    try:
        return run(["arp", "-a"], capture_output=True, text=True, timeout=15, shell=False).stdout
    except Exception:
        return ""


def _private_ipv4(ip) -> str | None:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError, AttributeError):
        return None
    if addr.version != 4 or not any(addr in block for block in RFC1918):
        return None
    return str(addr)


def local_ipv4s(candidates: list[dict]) -> list[str]:
    ips = set()
    for c in candidates or []:
        ip = _private_ipv4((c or {}).get("ip") if isinstance(c, dict) else None)
        if ip:
            ips.add(ip)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = _private_ipv4(info[4][0])
            if ip:
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips)


def webview2_status() -> dict:
    """Check every WebView2 EdgeUpdate key. Returns present True/False/None plus per-key results."""
    if not IS_WIN:
        return {"present": None, "keys": []}
    rows = []
    try:
        import winreg
        guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        keys = (
            ("HKLM32", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\" + guid),
            ("HKLM64", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\" + guid),
            ("HKCU", winreg.HKEY_CURRENT_USER, "Software\\Microsoft\\EdgeUpdate\\Clients\\" + guid),
        )
        present = False
        for label, hive, sub in keys:
            row = {"hive": label, "key": sub, "pv": None, "ok": False}
            try:
                with winreg.OpenKey(hive, sub) as k:
                    pv, _ = winreg.QueryValueEx(k, "pv")
                    row["pv"] = str(pv).strip()
                    row["ok"] = bool(row["pv"])
                    if row["ok"]:
                        present = True
            except OSError as e:
                row["error"] = str(e)
            rows.append(row)
        return {"present": present, "keys": rows}
    except Exception as e:
        return {"present": None, "keys": rows, "error": str(e)}


def webview2_present() -> bool | None:
    """True/False on Windows, None elsewhere. Checks both the 32-bit EdgeUpdate key and the native 64-bit key."""
    return webview2_status().get("present")


def is_admin() -> bool:
    if not IS_WIN:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def hardware_info(run=winproc.run) -> dict:
    info = {"os": platform.platform(), "python": platform.python_version(), "cpu": platform.processor() or None, "ram_gb": None, "gpus": []}
    try:
        if IS_WIN:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            st = MEMORYSTATUSEX()
            st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
            info["ram_gb"] = round(st.ullTotalPhys / 2**30, 1)
        else:
            with open("/proc/meminfo") as f:
                kb = int(f.readline().split()[1])
            info["ram_gb"] = round(kb / 2**20, 1)
    except Exception:
        pass
    smi = shutil.which("nvidia-smi")
    if smi:
        try:
            out = run([smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
                      capture_output=True, text=True, timeout=15, shell=False).stdout
            for line in out.strip().splitlines():
                p = [x.strip() for x in line.split(",")]
                if len(p) >= 3:
                    vram = None
                    raw = (p[1] or "").strip()
                    if raw and raw.upper() not in {"N/A", "[N/A]", "NA"}:
                        try:
                            vram = int(float(raw.split()[0]))
                        except ValueError:
                            vram = None
                    info["gpus"].append({"name": p[0], "vram_mb": vram, "driver": p[2]})
        except Exception:
            pass
    return info
