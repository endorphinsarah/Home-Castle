"""Read-only hardware facts for model selection: GPUs (VRAM total/free), RAM, free disk.

VRAM: nvidia-smi first. Registry HardwareInformation.qwMemorySize (a 64-bit value) is the Windows fallback.
Win32_VideoController.AdapterRAM is NOT used: it is a 32-bit field and caps at about 4 GB.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys

MiB = 2**20
IS_WIN = sys.platform == "win32"
GPU_CLASS_KEY = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
NVSMI_QUERY = ["--query-gpu=index,name,memory.total,memory.free", "--format=csv,noheader,nounits"]


def _num(s: str):
    m = re.search(r"\d+(?:\.\d+)?", s or "")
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


def gpus_from_nvidia_smi(run=subprocess.run) -> list[dict]:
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


def detect(models_dir=".", run=subprocess.run, registry=registry_reader) -> dict:
    gpus = gpus_from_nvidia_smi(run)
    method = "nvidia-smi" if gpus else None
    if not gpus and IS_WIN:
        gpus = gpus_from_registry(registry)
        method = "registry" if gpus else method
    try:
        import diaglog
        best = max(gpus, key=lambda g: (g["vram_free_mb"] if g["vram_free_mb"] is not None else g["vram_total_mb"]), default=None)
        diaglog.log("INFO", "hardware_detect", method=method or "none", gpu_count=len(gpus),
                    gpu=(best or {}).get("name"), vram_total_mb=(best or {}).get("vram_total_mb"),
                    ram_mb=ram_mb().get("total_mb"), free_disk_bytes=free_disk_bytes(models_dir))
        if not gpus:
            diaglog.log("WARN", "gpu_not_detected", detail="nvidia-smi and registry returned no GPU")
    except Exception:
        pass
    best = max(gpus, key=lambda g: (g["vram_free_mb"] if g["vram_free_mb"] is not None else g["vram_total_mb"]), default=None)
    return {"gpus": gpus, "best_gpu": best, "ram": ram_mb(), "free_disk_bytes": free_disk_bytes(models_dir)}
