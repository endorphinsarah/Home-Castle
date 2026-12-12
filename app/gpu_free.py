"""'Free up GPU' helper. Lists apps that are using the GPU (or are known to be heavy) so the user can CHOOSE to close them.

Safety (all enforced here, tested in tests/test_gpu_free.py):
  * HARD DENYLIST: system/critical processes, antivirus, graphics drivers, this app and everything it started
    (llama-server, Ollama, WebView2) can never be listed and can never be closed, even if a client asks by PID.
  * 'Close selected' = graceful only (WM_CLOSE to the app's windows; SIGTERM off Windows).
  * 'Force close' only for a PID that was gracefully asked at least 10 s ago, still runs, and only with an explicit
    separate confirmation of the unsaved-work warning.
  * Every action re-checks the denylist at the moment of the action, and PIDs must come from the last scan.
"""
from __future__ import annotations

import csv
import io
import os
import re
import signal
import subprocess
import sys
import time

import hardware

IS_WIN = sys.platform == "win32"
FORCE_AFTER_S = 10

# ---------- hard denylist ----------
DENY_NAMES = {
    # Windows core / shell
    "system", "system idle process", "registry", "memory compression", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe",
    "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "searchindexer.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "textinputhost.exe", "audiodg.exe", "spoolsv.exe", "wudfhost.exe", "conhost.exe", "dllhost.exe", "taskmgr.exe", "logonui.exe",
    "applicationframehost.exe", "securityhealthservice.exe", "securityhealthsystray.exe", "smartscreen.exe", "wmiprvse.exe", "dashost.exe",
    # Defender
    "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "mpcmdrun.exe", "sgrmbroker.exe",
    # this app's own stack
    "homecastle.exe", "homehardening.exe", "llama-server.exe", "llama-server", "ollama.exe", "ollama app.exe", "ollama", "msedgewebview2.exe", "nvidia-smi.exe", "nvidia-smi",
    # common AV / EDR
    "avp.exe", "ekrn.exe", "bdagent.exe", "vsserv.exe", "avgui.exe", "avastui.exe", "avastsvc.exe", "mbamservice.exe", "mbam.exe", "mcshield.exe",
    "mfemms.exe", "nortonsecurity.exe", "nsservice.exe", "csfalconservice.exe", "csagent.exe", "sentinelagent.exe", "sentinelservicehost.exe",
    "cb.exe", "cylancesvc.exe", "wrsa.exe", "savservice.exe", "sophosui.exe",
}
DENY_PREFIXES = ("nvidia", "nvdisplay", "nvcontainer", "nvtelemetry", "nvspcap", "nvwmi", "amd", "radeon", "atieclxx", "atiesrxx", "igfx", "igcc", "intel",
                 "kaspersky", "bitdefender", "avast", "avg", "avira", "mcafee", "norton", "malwarebytes", "eset", "sophos", "crowdstrike", "csfalcon",
                 "sentinel", "carbonblack", "cylance", "webroot", "trendmicro", "tmbmsrv", "tmccsf", "windowsdefender", "bdservice", "bdagent", "bdredline", "bdreinit", "vsserv", "ccsvc", "hmpalert", "msmp", "mpdefender")
DENY_PATH_FRAGMENTS = ("\\windows\\", "\\windows defender\\", "\\windows security\\", "\\driverstore\\", "\\nvidia corporation\\", "\\amd\\cnext\\",
                       "\\common files\\microsoft shared\\", "\\microsoft\\edgewebview\\")
DENY_USERS = ("system", "local service", "network service", "window manager", "font driver host", "umfd-")

# ---------- known heavy apps (listed only if running) ----------
HEAVY_NAMES = {"obs64.exe": "OBS Studio", "obs32.exe": "OBS Studio", "discord.exe": "Discord", "chrome.exe": "Chrome", "msedge.exe": "Edge",
               "firefox.exe": "Firefox", "brave.exe": "Brave", "opera.exe": "Opera", "vivaldi.exe": "Vivaldi"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
GAME_PATH_FRAGMENTS = ("\\steamapps\\common\\", "\\epic games\\", "\\gog galaxy\\games\\", "\\xboxgames\\", "\\riot games\\", "\\ubisoft game launcher\\games\\",
                       "\\ea games\\", "\\origin games\\")


def _norm_path(p) -> str:
    return (p or "").replace("/", "\\").lower()


def is_denied(pid: int, name: str | None, exe: str | None, own: set[int], username: str | None = None) -> tuple[bool, str]:
    """Single choke point. True means: never list, never close."""
    if pid in own or pid <= 4:
        return True, "this app or a core system process"
    n = (name or "").strip().lower()
    if not n:
        return True, "unknown process"
    if n in DENY_NAMES or any(n.startswith(p) for p in DENY_PREFIXES):
        return True, "system, security, driver or this app's own process"
    pth = _norm_path(exe)
    if pth and any(f in pth for f in DENY_PATH_FRAGMENTS):
        return True, "lives in a Windows/driver/security folder"
    u = (username or "").strip().lower()
    if u and any(x in u for x in DENY_USERS):
        return True, "runs as a system account"
    return False, ""


def own_pids() -> set[int]:
    """This process, its parents up to the root, and all descendants (llama-server, WebView2...)."""
    s = {os.getpid(), os.getppid()}
    try:
        import psutil
        me = psutil.Process()
        s |= {c.pid for c in me.children(recursive=True)}
        s |= {p.pid for p in me.parents()}
    except Exception:
        pass
    return s


# ---------- data sources (injectable for tests) ----------

def parse_compute_apps(text: str) -> dict[int, dict]:
    out = {}
    for row in csv.reader(io.StringIO(text or "")):
        if len(row) < 3 or not row[0].strip().isdigit():
            continue
        mem = re.search(r"\d+", row[2])
        out[int(row[0])] = {"name": os.path.basename(row[1].strip().replace("\\", "/")), "exe": row[1].strip(), "vram_mb": int(mem.group()) if mem else None, "kind": "gpu_compute"}
    return out


def parse_pmon(text: str) -> dict[int, dict]:
    out = {}
    for line in (text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        t = line.split()
        if len(t) < 8 or not t[1].isdigit():
            continue
        mem = int(t[4]) if t[4].isdigit() else None
        out[int(t[1])] = {"name": t[-1], "exe": None, "vram_mb": mem, "kind": "gpu_graphics" if "G" in t[2] else "gpu_compute"}
    return out


def nvsmi_gpu_processes(run=subprocess.run) -> dict[int, dict]:
    smi = hardware.find_nvidia_smi()
    if not smi:
        return {}
    try:
        cp = run([smi, "--query-compute-apps=pid,process_name,used_gpu_memory", "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=20, shell=False)
        found = parse_compute_apps(cp.stdout)
    except Exception:
        found = {}
    try:
        cp = run([smi, "pmon", "-c", "1"], capture_output=True, text=True, timeout=20, shell=False)
        for pid, d in parse_pmon(cp.stdout).items():
            found.setdefault(pid, d)
    except Exception:
        pass
    return found


def list_processes() -> list[dict]:
    try:
        import psutil
        rows = []
        for p in psutil.process_iter(["pid", "name", "exe", "username"]):
            i = p.info
            rows.append({"pid": i["pid"], "name": i.get("name"), "exe": i.get("exe"), "username": i.get("username")})
        return rows
    except ImportError:
        pass
    if IS_WIN:
        try:
            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20, shell=False).stdout
            return [{"pid": int(r[1]), "name": r[0], "exe": None, "username": None} for r in csv.reader(io.StringIO(out)) if len(r) > 1 and r[1].isdigit()]
        except Exception:
            return []
    return []


def pid_alive(pid: int) -> bool:
    try:
        import psutil
        return psutil.pid_exists(pid)
    except ImportError:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def post_wm_close(pid: int) -> int:
    """Graceful close: ask the app's visible top-level windows to close. Returns how many windows were asked."""
    if not IS_WIN:
        os.kill(pid, signal.SIGTERM)
        return 1
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    WM_CLOSE = 0x0010
    hits = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and user32.IsWindowVisible(hwnd):
            hits.append(hwnd)
        return True
    user32.EnumWindows(PROC(cb), 0)
    for h in hits:
        user32.PostMessageW(h, WM_CLOSE, 0, 0)
    return len(hits)


def force_kill(pid: int) -> None:
    if IS_WIN:
        subprocess.run(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True, timeout=20, shell=False)
    else:
        os.kill(pid, signal.SIGKILL)


class GpuFree:
    def __init__(self, gpu_procs=nvsmi_gpu_processes, procs=list_processes, own=own_pids, closer=post_wm_close, killer=force_kill,
                 alive=pid_alive, vram=None, clock=time.time, ledger=None):
        self._gpu_procs, self._procs, self._own, self._closer, self._killer, self._alive = gpu_procs, procs, own, closer, killer, alive
        self._vram = vram or (lambda: (hardware.detect().get("best_gpu") or {}).get("vram_free_mb"))
        self.clock, self.ledger = clock, ledger or (lambda *a, **k: None)
        self._last: dict[int, dict] = {}
        self._requested: dict[int, float] = {}
        self.vram_before = None

    def _classify(self, pid, info, gpu) -> dict | None:
        own = self._own()
        denied, _ = is_denied(pid, info.get("name"), info.get("exe"), own, info.get("username"))
        if denied:
            return None
        name = (info.get("name") or "").lower()
        kinds, notes = [], []
        if gpu:
            kinds.append(gpu["kind"])
        if name in HEAVY_NAMES:
            kinds.append("known_heavy")
        pth = _norm_path(info.get("exe") or (gpu or {}).get("exe"))
        if any(f in pth for f in GAME_PATH_FRAGMENTS):
            kinds.append("game")
        if not kinds:
            return None
        if name in BROWSERS:
            notes.append("Closing a browser can lose open tabs or unsent forms.")
        if "game" in kinds:
            notes.append("Games can lose unsaved progress.")
        return {"pid": pid, "name": info.get("name"), "label": HEAVY_NAMES.get(name, info.get("name")), "exe": info.get("exe") or (gpu or {}).get("exe"),
                "vram_mb": (gpu or {}).get("vram_mb"), "kinds": sorted(set(kinds)), "notes": notes}

    def scan(self) -> dict:
        self.vram_before = self._vram()
        gpu = self._gpu_procs()
        items = {}
        for p in self._procs():
            it = self._classify(p["pid"], p, gpu.get(p["pid"]))
            if it:
                items[p["pid"]] = it
        for pid, g in gpu.items():                     # GPU users the process list could not see (e.g. no psutil path)
            if pid not in items:
                it = self._classify(pid, {"name": g.get("name"), "exe": g.get("exe")}, g)
                if it:
                    items[pid] = it
        self._last = items
        return {"vram_free_mb": self.vram_before, "items": sorted(items.values(), key=lambda i: -(i["vram_mb"] or 0))}

    def _current(self, pid: int) -> tuple[dict | None, str]:
        """Re-validate a PID from the last scan against the denylist right now."""
        if pid not in self._last:
            return None, "not in the last scan"
        cur = next((p for p in self._procs() if p["pid"] == pid), None)
        if cur is None:
            return None, "already closed"
        denied, why = is_denied(pid, cur.get("name"), cur.get("exe"), self._own(), cur.get("username"))
        if denied:
            return None, "protected: " + why
        if (cur.get("name") or "").lower() != (self._last[pid]["name"] or "").lower():
            return None, "the process changed since the scan; scan again"
        return cur, ""

    def close_selected(self, pids: list[int]) -> list[dict]:
        res = []
        for pid in pids:
            cur, why = self._current(int(pid))
            if cur is None:
                res.append({"pid": pid, "status": "refused" if why != "already closed" else "gone", "detail": why})
                self.ledger("gpu_close_refused", pid=pid, why=why)
                continue
            n = self._closer(int(pid))
            self._requested[int(pid)] = self.clock()
            res.append({"pid": pid, "status": "close_requested" if n else "no_window", "detail": f"asked {n} window(s) to close" if n else "no window to ask; force close is possible after 10 s"})
            self.ledger("gpu_close_requested", pid=pid, name=cur.get("name"), windows=n)
        return res

    def force_close(self, pid: int, confirm_unsaved: bool) -> dict:
        pid = int(pid)
        if not confirm_unsaved:
            return {"pid": pid, "status": "refused", "detail": "Confirm that unsaved work in this app will be lost."}
        t = self._requested.get(pid)
        if t is None:
            return {"pid": pid, "status": "refused", "detail": "Ask it to close normally first."}
        wait = FORCE_AFTER_S - (self.clock() - t)
        if wait > 0:
            return {"pid": pid, "status": "refused", "detail": f"Wait {int(wait) + 1} more seconds for it to close on its own."}
        if not self._alive(pid):
            return {"pid": pid, "status": "gone", "detail": "already closed"}
        cur, why = self._current(pid)
        if cur is None:
            return {"pid": pid, "status": "refused", "detail": why}
        self._killer(pid)
        self.ledger("gpu_force_closed", pid=pid, name=cur.get("name"))
        return {"pid": pid, "status": "force_closed", "detail": "ended"}

    def vram_now(self):
        return {"before_mb": self.vram_before, "after_mb": self._vram()}
