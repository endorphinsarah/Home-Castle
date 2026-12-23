"""Read-only hardware facts for model selection: GPUs (VRAM total/free), RAM, free disk.

VRAM: nvidia-smi first. Registry HardwareInformation.qwMemorySize (a 64-bit value) is the Windows fallback.
Win32_VideoController.AdapterRAM is NOT used: it is a 32-bit field and caps at about 4 GB.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import sys
import time

import winproc

MiB = 2**20
IS_WIN = sys.platform == "win32"
GPU_CLASS_KEY = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
NVSMI_QUERY = ["--query-gpu=index,name,memory.total,memory.free", "--format=csv,noheader,nounits"]


def _num(s: str):
    raw = (s or "").strip()
    if not raw or re.fullmatch(r"\[?\s*N/?A\s*\]?", raw, re.I):
        return None
    m = re.search(r"\d+(?:\.\d+)?", raw)
    return int(float(m.group())) if m else None


def parse_nvidia_smi_csv(text: str) -> list[dict]:
    """Accepts 'noheader,nounits' output and the plain --format=csv output (header row, '8192 MiB' values)."""
    gpus = []
    for line in (text or "").splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 4 or not parts[0].isdigit():
            continue                                  # header or junk
        total, free = _num(parts[2]), _num(parts[3])
        if total is None:
            try:
                import diaglog
                diaglog.log("WARN", "gpu_vram_unreadable", gpu=parts[1], total=parts[2], free=parts[3])
            except Exception:
                pass
            continue
        gpus.append({"index": int(parts[0]), "name": parts[1], "vram_total_mb": total, "vram_free_mb": free if free is not None else total,
                     "source": "nvidia-smi"})
    return gpus


def find_nvidia_smi() -> str | None:
    import os
    w = shutil.which("nvidia-smi")
    if w:
        return w
    for p in (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "nvidia-smi.exe"),
              os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe")):
        if os.path.isfile(p):
            return p
    return None


def gpus_from_nvidia_smi(run=winproc.run) -> list[dict]:
    smi = find_nvidia_smi()
    if not smi:
        return []
    try:
        cp = run([smi] + NVSMI_QUERY, capture_output=True, text=True, timeout=20, shell=False)
        gpus = parse_nvidia_smi_csv(cp.stdout)
        if not gpus:
            try:
                import diaglog
                diaglog.log("WARN", "nvidia_smi_empty", stderr=(cp.stderr or "")[:200], stdout=(cp.stdout or "")[:200])
            except Exception:
                pass
        return gpus
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("nvidia_smi_failed", e)
        except Exception:
            pass
        return []


def registry_reader():
    """Yields (driver_desc, qwMemorySize) for each display adapter key. Windows only."""
    import winreg
    out = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, GPU_CLASS_KEY) as k:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            if not sub.isdigit():
                continue
            try:
                with winreg.OpenKey(k, sub) as sk:
                    desc = winreg.QueryValueEx(sk, "DriverDesc")[0]
                    raw = winreg.QueryValueEx(sk, "HardwareInformation.qwMemorySize")[0]
                    if isinstance(raw, (bytes, bytearray)):
                        raw = int.from_bytes(raw[:8], "little")
                    out.append((str(desc), int(raw)))
            except OSError:
                continue
    return out


def gpus_from_registry(reader=registry_reader) -> list[dict]:
    """Fallback. Free VRAM is unknown here, so it is reported as None (callers must treat None as 'assume total')."""
    try:
        rows = reader()
    except Exception:
        return []
    return [{"index": i, "name": d, "vram_total_mb": int(q // MiB), "vram_free_mb": None, "source": "registry qwMemorySize"} for i, (d, q) in enumerate(rows) if q > 0]


def ram_mb() -> dict:
    """Total and available physical RAM in MiB."""
    try:
        if IS_WIN:
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            st = MS()
            st.dwLength = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
            return {"total_mb": st.ullTotalPhys // MiB, "available_mb": st.ullAvailPhys // MiB}
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) // 1024
        return {"total_mb": info["MemTotal"], "available_mb": info.get("MemAvailable", info["MemTotal"])}
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("ram_read_failed", e)
        except Exception:
            pass
        return {"total_mb": None, "available_mb": None}


def cpu_info() -> dict:
    """CPU name and logical processor count. Read-only."""
    try:
        name = (platform.processor() or "").strip() or None
        if not name:
            name = (platform.machine() or "").strip() or None
        return {"name": name, "logical_count": os.cpu_count()}
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("cpu_read_failed", e)
        except Exception:
            pass
        return {"name": None, "logical_count": None}


def free_disk_bytes(path) -> int | None:
    try:
        import os
        p = str(path)
        while p and not os.path.exists(p):
            p = os.path.dirname(p)
        return shutil.disk_usage(p or ".").free
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("disk_read_failed", e)
        except Exception:
            pass
        return None


_DETECT_CACHE: dict = {"t": 0.0, "key": None, "value": None}
DETECT_CACHE_TTL_S = 60.0


def _best_gpu(gpus: list[dict]) -> dict | None:
    """Pick the GPU with the most total VRAM. Ties keep the lower nvidia-smi index."""
    if not gpus:
        return None
    return max(gpus, key=lambda g: (int(g.get("vram_total_mb") or 0), -int(g.get("index") or 0)))


def detect(models_dir=".", run=winproc.run, registry=registry_reader, cache_ttl: float = DETECT_CACHE_TTL_S) -> dict:
    use_cache = cache_ttl and run is winproc.run and registry is registry_reader
    cache_key = str(models_dir)
    if use_cache and _DETECT_CACHE["value"] is not None and _DETECT_CACHE["key"] == cache_key:
        if time.monotonic() - _DETECT_CACHE["t"] < cache_ttl:
            return _DETECT_CACHE["value"]
    gpus = gpus_from_nvidia_smi(run)
    method = "nvidia-smi" if gpus else None
    if not gpus and IS_WIN:
        gpus = gpus_from_registry(registry)
        method = "registry" if gpus else method
    best = _best_gpu(gpus)
    ram = ram_mb()
    disk = free_disk_bytes(models_dir)
    cpu = cpu_info()
    try:
        import diaglog
        for g in gpus:
            diaglog.log("INFO", "gpu_detected", index=g.get("index"), gpu=g.get("name"),
                        vram_total_mb=g.get("vram_total_mb"), vram_free_mb=g.get("vram_free_mb"),
                        source=g.get("source"))
        diaglog.log("INFO", "hardware_detect", method=method or "none", gpu_count=len(gpus),
                    gpu=(best or {}).get("name"), vram_total_mb=(best or {}).get("vram_total_mb"),
                    ram_mb=ram.get("total_mb"), ram_available_mb=ram.get("available_mb"),
                    free_disk_bytes=disk, cpu=cpu.get("name"), cpu_logical=cpu.get("logical_count"))
        if not gpus:
            diaglog.log("WARN", "gpu_not_detected", detail="nvidia-smi and registry returned no GPU")
        if ram.get("total_mb") is None:
            diaglog.log("ERROR", "hardware_detect_failed", detail="RAM could not be read")
        if disk is None:
            diaglog.log("ERROR", "hardware_detect_failed", detail="free disk could not be read")
    except Exception:
        pass
    out = {"gpus": gpus, "best_gpu": best, "ram": ram, "free_disk_bytes": disk, "cpu": cpu}
    if use_cache:
        _DETECT_CACHE.update(t=time.monotonic(), key=cache_key, value=out)
    return out
