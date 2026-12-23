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
import sys
import time

import hardware
import winproc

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
HEAVY_NAMES = {"obs64.exe": "OBS Studio", "obs32.exe": "OBS Studio", "discord.exe": "Discord", "chrome.exe": "Google Chrome",
               "msedge.exe": "Microsoft Edge", "firefox.exe": "Firefox", "brave.exe": "Brave", "opera.exe": "Opera",
               "vivaldi.exe": "Vivaldi", "telegram.exe": "Telegram", "steam.exe": "Steam", "steamwebhelper.exe": "Steam"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
APP_FAMILIES = {"obs64.exe": "obs", "obs32.exe": "obs", "steam.exe": "steam", "steamwebhelper.exe": "steam"}
GAME_PATH_FRAGMENTS = ("\\steamapps\\common\\", "\\epic games\\", "\\gog galaxy\\games\\", "\\xboxgames\\", "\\riot games\\", "\\ubisoft game launcher\\games\\",
                       "\\ea games\\", "\\origin games\\")


def _norm_path(p) -> str:
    return (p or "").replace("/", "\\").lower()


def _proc_key(name: str | None, exe: str | None = None) -> str:
    raw = (name or os.path.basename((exe or "").replace("/", "\\")) or "").strip().lower()
    return raw


def group_id_for(name: str | None, exe: str | None = None) -> str:
    key = _proc_key(name, exe)
    return APP_FAMILIES.get(key, key or "app")


def friendly_app_name(name: str | None, exe: str | None = None) -> str:
    """Human label for the close-apps card. Never includes .exe, PIDs, or internal tags."""
    key = _proc_key(name, exe)
    if key in HEAVY_NAMES:
        return HEAVY_NAMES[key]
    family = APP_FAMILIES.get(key)
    if family == "obs":
        return "OBS Studio"
    if family == "steam":
        return "Steam"
    base = key[:-4] if key.endswith(".exe") else key
    if not base:
        base = os.path.splitext(os.path.basename(exe or "App"))[0]
    base = (base or "App").replace("_", " ").replace("-", " ").strip()
    return base[:1].upper() + base[1:] if base else "App"


def is_denied(pid: int, name: str | None, exe: str | None, own: set[int] | None, username: str | None = None) -> tuple[bool, str]:
    """Single choke point. True means: never list, never close."""
    if own is None:
        return True, "this app could not confirm which programs belong to it"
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


def psutil_available() -> bool:
    try:
        import psutil  # noqa: F401
        return True
    except ImportError:
        return False


def own_pids() -> set[int] | None:
    """This process, its parents up to the root, and all descendants (llama-server, WebView2...).

    None means the process tree could not be read. Callers must treat that as deny.
    """
    s = {os.getpid(), os.getppid()}
    try:
        import psutil
        me = psutil.Process()
        s |= {c.pid for c in me.children(recursive=True)}
        s |= {p.pid for p in me.parents()}
        return s
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("own_pids_failed", e)
        except Exception:
            pass
        return None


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


def nvsmi_gpu_processes(run=winproc.run) -> dict[int, dict]:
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
        for p in psutil.process_iter(["pid", "name", "exe", "username", "create_time"]):
            i = p.info
            rows.append({"pid": i["pid"], "name": i.get("name"), "exe": i.get("exe"), "username": i.get("username"),
                         "create_time": i.get("create_time")})
        return rows
    except ImportError:
        pass
    if IS_WIN:
        try:
            out = winproc.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20, shell=False).stdout
            return [{"pid": int(r[1]), "name": r[0], "exe": None, "username": None, "create_time": None} for r in csv.reader(io.StringIO(out)) if len(r) > 1 and r[1].isdigit()]
        except Exception:
            return []
    return []


def _win_pid_alive(pid: int) -> bool:
    """Safe Windows liveness check. Never uses os.kill(pid, 0), which terminates the process."""
    import ctypes
    from ctypes import wintypes
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def pid_alive(pid: int) -> bool:
    try:
        import psutil
        return bool(psutil.pid_exists(pid))
    except ImportError:
        pass
    except Exception:
        return False
    if IS_WIN:
        try:
            return _win_pid_alive(pid)
        except Exception:
            return False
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
        winproc.run(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True, timeout=20, shell=False)
    else:
        os.kill(pid, signal.SIGKILL)


class GpuFree:
    def __init__(self, gpu_procs=nvsmi_gpu_processes, procs=list_processes, own=own_pids, closer=post_wm_close, killer=force_kill,
                 alive=pid_alive, vram=None, clock=time.time, ledger=None):
        self._gpu_procs, self._procs, self._own, self._closer, self._killer, self._alive = gpu_procs, procs, own, closer, killer, alive
        self._vram = vram or (lambda: (hardware.detect().get("best_gpu") or {}).get("vram_free_mb"))
        self.clock, self.ledger = clock, ledger or (lambda *a, **k: None)
        self._last: dict[int, dict] = {}
        self._groups: dict[str, dict] = {}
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
            notes.append("Closing a browser will close open tabs.")
        if "game" in kinds:
            notes.append("Games can lose unsaved progress.")
        exe = info.get("exe") or (gpu or {}).get("exe")
        return {"pid": pid, "name": info.get("name"), "label": friendly_app_name(info.get("name"), exe),
                "exe": exe, "vram_mb": (gpu or {}).get("vram_mb"), "kinds": sorted(set(kinds)), "notes": notes,
                "group_id": group_id_for(info.get("name"), exe), "create_time": info.get("create_time")}

    def _group_items(self, items: dict[int, dict]) -> list[dict]:
        grouped: dict[str, list[dict]] = {}
        for it in items.values():
            grouped.setdefault(it["group_id"], []).append(it)
        out = []
        for gid, members in grouped.items():
            members.sort(key=lambda m: m["pid"])
            notes = []
            for m in members:
                for n in m["notes"]:
                    if n not in notes:
                        notes.append(n)
            pids = [m["pid"] for m in members]
            vram_vals = [m["vram_mb"] for m in members if m.get("vram_mb") is not None]
            out.append({
                "id": gid,
                "pid": pids[0],
                "pids": pids,
                "label": members[0]["label"],
                "notes": notes,
                "vram_mb": sum(vram_vals) if vram_vals else None,
            })
        out.sort(key=lambda i: (-(i["vram_mb"] or 0), i["label"].lower()))
        return out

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
        live = set(items)
        for pid in list(self._requested):
            if pid not in live:
                self._requested.pop(pid, None)
        grouped = self._group_items(items)
        self._groups = {g["id"]: g for g in grouped}
        try:
            import diaglog
            diaglog.log("INFO", "gpu_scan",
                        raw=[{"pid": it["pid"], "name": it.get("name"), "exe": it.get("exe"), "kinds": it.get("kinds"),
                              "vram_mb": it.get("vram_mb"), "group_id": it.get("group_id")} for it in items.values()],
                        groups=[{"id": g["id"], "label": g["label"], "pids": g["pids"]} for g in grouped])
        except Exception:
            pass
        return {"vram_free_mb": self.vram_before, "items": grouped}

    def _expand_pids(self, pids: list[int]) -> list[int]:
        wanted, seen = [], set()
        for pid in pids:
            pid = int(pid)
            group = next((g for g in getattr(self, "_groups", {}).values() if pid in g["pids"] or pid == g["pid"]), None)
            targets = list(group["pids"]) if group else [pid]
            for p in targets:
                if p not in seen:
                    seen.add(p)
                    wanted.append(p)
        return wanted

    def _current(self, pid: int) -> tuple[dict | None, str]:
        """Re-validate a PID from the last scan against the denylist right now."""
        if pid not in self._last:
            return None, "Look for heavy apps again first."
        cur = next((p for p in self._procs() if p["pid"] == pid), None)
        if cur is None:
            return None, "already closed"
        denied, why = is_denied(pid, cur.get("name"), cur.get("exe"), self._own(), cur.get("username"))
        if denied:
            return None, "This app is protected and was left open."
        last = self._last[pid]
        if (cur.get("name") or "").lower() != (last.get("name") or "").lower():
            return None, "That app changed. Look for heavy apps again."
        last_created, now_created = last.get("create_time"), cur.get("create_time")
        if last_created is not None and now_created is not None and last_created != now_created:
            return None, "That app changed. Look for heavy apps again."
        return cur, ""

    def close_selected(self, pids: list[int]) -> list[dict]:
        res = []
        seen_groups = set()
        for pid in self._expand_pids(pids):
            group = next((g for g in getattr(self, "_groups", {}).values() if pid in g["pids"]), None)
            gid = (group or {}).get("id")
            cur, why = self._current(int(pid))
            if cur is None:
                status = "refused" if why != "already closed" else "gone"
                if gid and gid in seen_groups:
                    continue
                if gid:
                    seen_groups.add(gid)
                res.append({"pid": pid, "id": gid, "label": (group or {}).get("label"), "pids": (group or {}).get("pids") or [pid],
                            "status": status, "detail": why})
                self.ledger("gpu_close_refused", pid=pid, why=why)
                try:
                    import diaglog
                    diaglog.log("INFO", "gpu_close_refused", pid=pid, group_id=gid, why=why)
                except Exception:
                    pass
                continue
            n = self._closer(int(pid))
            self._requested[int(pid)] = self.clock()
            self.ledger("gpu_close_requested", pid=pid, name=cur.get("name"), windows=n)
            try:
                import diaglog
                diaglog.log("INFO", "gpu_close_requested", pid=pid, name=cur.get("name"), group_id=gid, windows=n)
            except Exception:
                pass
            if gid and gid in seen_groups:
                # Keep one user-facing result per app; later PIDs still get closed above.
                prev = next(r for r in res if r.get("id") == gid)
                if n:
                    prev["status"] = "close_requested"
                    prev["detail"] = "asked to close"
                continue
            if gid:
                seen_groups.add(gid)
            res.append({"pid": (group or {}).get("pid") or pid, "id": gid, "label": (group or {}).get("label"),
                        "pids": (group or {}).get("pids") or [pid],
                        "status": "close_requested" if n else "no_window",
                        "detail": "asked to close" if n else "did not close yet; you can force close after 10 seconds"})
        return res

    def force_close(self, pid: int, confirm_unsaved: bool) -> dict:
        pid = int(pid)
        group = next((g for g in getattr(self, "_groups", {}).values() if pid in g["pids"] or pid == g.get("pid")), None)
        targets = list((group or {}).get("pids") or [pid])
        if not confirm_unsaved:
            return {"pid": pid, "status": "refused", "detail": "Confirm that unsaved work in this app will be lost."}
        if not psutil_available():
            try:
                import diaglog
                diaglog.log("WARN", "gpu_force_refused", pid=pid, why="process details unavailable")
            except Exception:
                pass
            return {"pid": pid, "status": "refused", "detail": "Force close is not available right now."}
        alive_targets = [p for p in targets if self._alive(p)]
        if not alive_targets:
            for p in targets:
                self._requested.pop(p, None)
            return {"pid": pid, "status": "gone", "detail": "already closed"}
        missing = [p for p in alive_targets if p not in self._requested]
        if missing:
            return {"pid": pid, "status": "refused", "detail": "Ask it to close normally first."}
        waits = [FORCE_AFTER_S - (self.clock() - self._requested[p]) for p in alive_targets]
        wait = max(waits) if waits else 0
        if wait > 0:
            return {"pid": pid, "status": "refused", "detail": f"Wait {int(wait) + 1} more seconds for it to close on its own."}
        killed = []
        last_why = "already closed"
        for p in targets:
            if not self._alive(p):
                self._requested.pop(p, None)
                continue
            cur, why = self._current(p)
            if cur is None:
                last_why = why
                continue
            self._killer(p)
            killed.append(p)
            self._requested.pop(p, None)
            self.ledger("gpu_force_closed", pid=p, name=cur.get("name"), group_id=(group or {}).get("id"))
            try:
                import diaglog
                diaglog.log("INFO", "gpu_force_closed", pid=p, name=cur.get("name"), group_id=(group or {}).get("id"))
            except Exception:
                pass
        if killed:
            return {"pid": pid, "pids": killed, "status": "force_closed", "detail": "ended"}
        if all(not self._alive(p) for p in targets):
            for p in targets:
                self._requested.pop(p, None)
            return {"pid": pid, "status": "gone", "detail": "already closed"}
        return {"pid": pid, "status": "refused", "detail": last_why}

    def vram_now(self):
        return {"before_mb": self.vram_before, "after_mb": self._vram()}
