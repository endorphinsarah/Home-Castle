"""Policy, human gate, runner and local HTTP API for the home-hardening PoC.

Trust model (the thing this file exists to enforce):
  * The model is UNTRUSTED text. It can only suggest an action NAME from ALLOWED_ACTIONS. It never supplies flags,
    targets, paths or commands. This file builds the argv from code.
  * Nothing runs until a human clicks Approve on a card that shows the exact command. One click = one command.
  * The subnet is detected from the active adapter, must be RFC1918, and must be typed back by the human.
  * Stage order is enforced here, not by the model.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import auditlog
import diaglog
import chips as chipsmod
import devices as devmod
import errors as errmod
import findings as findmod
import gpu_free
import hardware
import history as histmod
import inventory as inv
import llm as llmmod
import netident
import netinfo
import reminder as remmod
import report as reportmod
import settings as settmod
import winproc
from errors import PolicyError
from scope import ScopeError, parse_locked_network, require_targets

PROPOSAL_TTL_S = 600
PROBE_CACHE_TTL_S = 60.0


class Cancelled(Exception):
    """The user pressed Cancel while a scan was running."""


@dataclasses.dataclass(frozen=True)
class ActionSpec:
    name: str
    title: str
    stage: int
    requires: tuple[str, ...]
    kind: str                # "scan" | "setup"
    model_may_propose: bool
    elevatable: bool = False


ALLOWED_ACTIONS: dict[str, ActionSpec] = {
    "inventory_discovery": ActionSpec("inventory_discovery", "Host discovery (ping/ARP sweep, no port scan)", 1, (), "scan", True, elevatable=True),
    "inventory_ports": ActionSpec("inventory_ports", "Top-100 TCP connect scan of discovered hosts", 1, ("inventory_discovery",), "scan", True),
    "download_model": ActionSpec("download_model", "Download the local model", 0, (), "setup", False),
    # On-demand, user-initiated only (never proposed by the model, never in the automatic order):
    "verify_check": ActionSpec("verify_check", "Re-check one item (one device, one port)", 1, ("inventory_ports",), "scan", False),
    "schedule_reminder": ActionSpec("schedule_reminder", "Create a re-scan reminder (Windows Task Scheduler)", 0, (), "setup", False),
    "remove_reminder": ActionSpec("remove_reminder", "Remove the re-scan reminder", 0, (), "setup", False),
}
ON_DEMAND = {"verify_check", "schedule_reminder", "remove_reminder"}
ALLOWED_ARGS = {"verify_check": {"finding_id"}, "schedule_reminder": {"every_days", "time"}}
# Known future actions. Recognized only so the refusal message is clear. They can never run in this PoC.
FUTURE_ACTIONS = {"upnp_list", "wan_exposure_check", "default_creds_review", "wps_check", "remote_admin_check", "firmware_check",
                  "segmentation_plan", "config_audit", "verify", "differential"}


# ---------- argv construction and independent re-check ----------

def build_argv(action: str, nmap: str, net, run_dir: Path, cfg_scan: dict, mode: str, targets_file: Path | None = None,
               single: tuple[str, int] | None = None, tag: str = "0") -> list[str]:
    timing = str(cfg_scan.get("timing", "T3"))
    if timing not in cfg_scan.get("allowed_timings", ["T0", "T1", "T2", "T3"]):
        raise PolicyError(f"Timing {timing} is not allowed.")
    common = [f"-{timing}", "--max-retries", str(cfg_scan.get("max_retries", 1)), "--max-rate", str(cfg_scan.get("max_rate_pps", 100)), "-n"]
    if action == "inventory_discovery":
        argv = [nmap, "-sn"] + common + (["--unprivileged"] if mode == "connect" else []) + \
               ["-oX", str(run_dir / "discovery.xml"), "-oN", str(run_dir / "discovery.txt"), str(net)]
    elif action == "inventory_ports":
        if targets_file is None:
            raise PolicyError("No targets file.")
        argv = [nmap, "-sT", "--top-ports", str(cfg_scan.get("top_ports", 100)), "--open", "-Pn"] + common + \
               ["-oX", str(run_dir / "ports.xml"), "-oN", str(run_dir / "ports.txt"), "-iL", str(targets_file)]
    elif action == "verify_check":
        if single is None or not re.fullmatch(r"[0-9a-f]{1,16}", str(tag)):
            raise PolicyError("No single target for the re-check.")
        ip, port = single
        argv = [nmap, "-sT", "-Pn", "-p", str(int(port)), "--open"] + common +                ["-oX", str(run_dir / f"verify-{tag}.xml"), "-oN", str(run_dir / f"verify-{tag}.txt"), str(ip)]
    else:
        raise PolicyError(f"No command is defined for '{action}'.")
    return argv


def check_argv(argv: list[str], net, run_dir: Path, nmap: str) -> None:
    """Defence in depth: an independent whitelist check of the exact argv right before it runs."""
    if not argv or argv[0] != nmap:
        raise PolicyError("Refusing: wrong executable.")
    flags_plain = {"-sn", "-sT", "-Pn", "-n", "--open", "--unprivileged", "-T0", "-T1", "-T2", "-T3"}
    flags_int = {"--max-retries": (0, 2), "--max-rate": (1, 100), "--top-ports": (1, 100)}
    flags_path = {"-oX", "-oN", "-iL"}
    run_root = run_dir.resolve()
    i, positional = 1, []
    sawIL = False
    port_flag = None
    while i < len(argv):
        a = argv[i]
        if a in flags_plain:
            i += 1
        elif a in flags_int:
            if i + 1 >= len(argv) or not re.fullmatch(r"\d{1,4}", argv[i + 1]) or not (flags_int[a][0] <= int(argv[i + 1]) <= flags_int[a][1]):
                raise PolicyError(f"Refusing: bad value for {a}.")
            i += 2
        elif a == "-p":
            if i + 1 >= len(argv) or not re.fullmatch(r"\d{1,5}", argv[i + 1]) or not (1 <= int(argv[i + 1]) <= 65535):
                raise PolicyError("Refusing: -p must be exactly one port number.")
            port_flag = int(argv[i + 1])
            i += 2
        elif a in flags_path:
            if i + 1 >= len(argv):
                raise PolicyError(f"Refusing: {a} needs a path.")
            p = Path(argv[i + 1]).resolve()
            if run_root not in p.parents:
                raise PolicyError("Refusing: file path outside the run folder.")
            if a == "-iL":
                sawIL = True
                try:
                    lines = [l.strip() for l in p.read_text().splitlines() if l.strip()]
                except OSError:
                    raise PolicyError("Refusing: targets file unreadable.") from None
                if not lines:
                    raise PolicyError("Refusing: empty targets file.")
                try:
                    require_targets(net, lines)
                except ScopeError as e:
                    raise PolicyError(f"Refusing: {e}") from None
            i += 2
        elif a.startswith("-"):
            raise PolicyError(f"Refusing: flag '{a}' is not on the allowlist.")
        else:
            positional.append(a)
            i += 1
    if sawIL and positional:
        raise PolicyError("Refusing: unexpected extra target.")
    if port_flag is not None:
        if "--top-ports" in argv:
            raise PolicyError("Refusing: -p and --top-ports cannot be combined.")
        if sawIL or len(positional) != 1 or "/" in positional[0]:
            raise PolicyError("Refusing: a single-port re-check must target exactly one device.")
        try:
            tgt = require_targets(net, [positional[0]])
        except ScopeError as e:
            raise PolicyError(f"Refusing: {e}") from None
        if len(tgt) != 1:
            raise PolicyError("Refusing: a single-port re-check must target exactly one device.")
        return
    if not sawIL and positional != [str(net)]:
        raise PolicyError("Refusing: the only target allowed is the confirmed subnet.")


# ---------- command executor (swap out in tests) ----------

def _taskkill_tree(pid: int, force: bool) -> None:
    """End a Windows process and its children. /T is the process-tree equivalent of a POSIX process group."""
    cmd = ["taskkill", "/PID", str(int(pid)), "/T"]
    if force:
        cmd.append("/F")
    winproc.run(cmd, capture_output=True, timeout=20, shell=False)


def run_command(argv: list[str], elevated: bool, log_path: Path, timeout: int = 1800, on_proc=None) -> int:
    """Runs argv without a shell. on_proc(proc) lets the caller kill the child (Cancel button)."""
    if elevated and sys.platform == "win32":
        return _run_elevated_windows(argv, timeout)
    extra = {"start_new_session": True} if sys.platform != "win32" else {}
    diaglog.log("INFO", "subprocess_start", command=Path(argv[0]).name if argv else "", argc=len(argv), elevated=elevated)
    try:
        proc = winproc.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, shell=False, **extra)
    except OSError as e:
        diaglog.exception("subprocess_launch_failed", e, command=Path(argv[0]).name if argv else "")
        raise
    if sys.platform == "win32":
        try:
            proc._hh_job = llmmod.attach_job(proc)
        except Exception:
            proc._hh_job = None
    if on_proc:
        on_proc(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        diaglog.log("ERROR", "subprocess_timeout", command=Path(argv[0]).name if argv else "", timeout=timeout)
        stop_process(proc, grace_s=1.0)
        out, err = proc.communicate()
    log_path.write_text((out or "") + "\n--- stderr ---\n" + (err or ""), encoding="utf-8", errors="replace")
    rc = proc.returncode
    if rc:
        diaglog.log("ERROR", "subprocess_nonzero", command=Path(argv[0]).name if argv else "", exit_code=rc, stderr=(err or "")[:300])
    else:
        diaglog.log("INFO", "subprocess_done", command=Path(argv[0]).name if argv else "", exit_code=rc)
    return rc


def stop_process(proc, grace_s: float = 3.0) -> None:
    """Stop a scan process and its children. Safe to call on an already finished process."""
    if proc is None or proc.poll() is not None:
        return
    if sys.platform == "win32":
        job = getattr(proc, "_hh_job", None)
        if job is not None:
            try:
                job.terminate()
            except Exception:
                _taskkill_tree(proc.pid, force=False)
        else:
            try:
                _taskkill_tree(proc.pid, force=False)
            except Exception:
                proc.terminate()
        try:
            proc.wait(timeout=grace_s)
        except Exception:
            try:
                _taskkill_tree(proc.pid, force=True)
            except Exception:
                pass
            try:
                proc.kill()
            except Exception:
                pass
        return

    def sig(kill: bool) -> None:
        import signal
        os.killpg(proc.pid, signal.SIGKILL if kill else signal.SIGTERM)
    try:
        sig(False)
        proc.wait(timeout=grace_s)
    except Exception:
        try:
            sig(True)
        except Exception:
            pass


def _run_elevated_windows(argv: list[str], timeout: int) -> int:
    """UAC prompt (Windows shows it; that is a second human gate). Output goes to the -oN/-oX files, not a pipe.

    The elevated process is outside this app's job, so Cancel cannot stop it. A timeout does stop it.
    Handles are passed as HANDLE, not as a default 32-bit int.
    """
    import ctypes
    from ctypes import wintypes

    class SEI(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
                    ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                    ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SEI)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    sei = SEI()
    sei.cbSize = ctypes.sizeof(SEI)
    sei.fMask = 0x40  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = argv[0]
    sei.lpParameters = subprocess.list2cmdline(argv[1:])
    sei.nShow = 0
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        diaglog.log("WARN", "uac_declined", detail="elevated scan was not started")
        raise PolicyError("Administrator permission was not granted (UAC declined or failed).")
    if not sei.hProcess:
        raise PolicyError("Windows did not return a process for the elevated scan, so it was not run.")
    WAIT_TIMEOUT = 0x102
    STILL_ACTIVE = 259
    wait_ms = min(max(int(timeout), 1) * 1000, 0xFFFFFFFE)
    waited = kernel32.WaitForSingleObject(sei.hProcess, wait_ms)
    if waited == WAIT_TIMEOUT:
        kernel32.TerminateProcess(sei.hProcess, 1)
        kernel32.WaitForSingleObject(sei.hProcess, 5000)
        kernel32.CloseHandle(sei.hProcess)
        raise PolicyError("The elevated scan timed out and was stopped. Nothing on your devices was changed.")
    code = wintypes.DWORD()
    if not kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code)):
        kernel32.CloseHandle(sei.hProcess)
        raise PolicyError("Could not read the result of the elevated scan.")
    kernel32.CloseHandle(sei.hProcess)
    if int(code.value) == STILL_ACTIVE:
        raise PolicyError("The elevated scan did not finish.")
    return int(code.value)


# ---------- proposals ----------

@dataclasses.dataclass
class Proposal:
    id: str
    action: str
    argv: list[str]
    display: str
    cidr: str
    targets: list[str]
    mode: str
    origin: str
    created: float
    elevation_available: bool
    status: str = "pending"      # pending | running | done | declined | expired | error | cancelled
    plain: str = ""
    meta: dict = dataclasses.field(default_factory=dict)

    def view(self, now: float) -> dict:
        spec = ALLOWED_ACTIONS[self.action]
        return {"id": self.id, "action": self.action, "title": spec.title, "command": self.display, "cidr": self.cidr,
                "target_count": len(self.targets), "targets_preview": self.targets[:12], "mode": self.mode, "origin": self.origin,
                "elevation_available": self.elevation_available, "status": self.status,
                "expires_in_s": max(0, int(PROPOSAL_TTL_S - (now - self.created))), "kind": spec.kind,
                "plain": self.plain, "meta": self.meta}


class Backend:
    def __init__(self, cfg: dict, data_dir: Path, llm_mgr, app_dir: Path, nmap_path: str | None = None, npcap: bool | None = None,
                 executor=None, subnets: list[dict] | None = None, arp_text=None, local_ips: list[str] | None = None,
                 clock=time.time, gpu=None, ssid_fn=None, vpn_fn=None, setup_runner=None):
        self.cfg = cfg
        self.data_dir = Path(data_dir)
        self.runs_dir = self.data_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.llm_mgr = llm_mgr
        self.app_dir = Path(app_dir)
        self.nmap = nmap_path if nmap_path is not None else netinfo.find_nmap(cfg.get("scan", {}).get("nmap_path"))
        self.npcap = netinfo.npcap_present() if npcap is None else npcap
        self.executor = executor if executor is not None else self._default_exec
        self.clock = clock
        self._detect_live = subnets is None
        self.candidates = subnets if subnets is not None else netinfo.detect_subnets()
        if not self.candidates:
            diaglog.log("WARN", "no_active_adapter", detail="no adapter with a default gateway was detected")
        if not self.nmap:
            diaglog.log("WARN", "nmap_missing", detail="Stage 1 will offer the arp -a fallback")
        if not self.npcap:
            diaglog.log("INFO", "npcap_missing", detail="unprivileged connect scans only")
        self._arp_text = arp_text
        self._local_ips = local_ips
        self.lock = threading.RLock()
        self.locked_net = None
        self.done: set[str] = set()
        self.discovered: list[str] = []
        self.proposals: dict[str, Proposal] = {}
        self.history: list[dict] = []
        self.job: dict = {"status": "idle"}
        self.inventory: dict | None = None
        self.diff: dict | None = None
        self.summary: str | None = None
        self.run_id: str | None = None
        self.run_dir: Path | None = None
        self.notes: list[str] = []
        self.last_zip: str | None = None
        self.gpu = gpu if gpu is not None else gpu_free.GpuFree(ledger=self._ledger)
        self.settings = settmod.Settings(self.data_dir / "settings.json", {"idle_unload_minutes": int(cfg.get("idle_unload_minutes", 15))})
        self.devices = devmod.DeviceRegistry(self.data_dir / "devices.json")
        self.homenet = netident.HomeNetwork(self.data_dir / "home-network.json")
        self._ssid_fn = ssid_fn or netident.current_ssid
        self._vpn_fn = vpn_fn or netident.vpn_active
        self._setup_runner = setup_runner
        self._cancel = threading.Event()
        self._proc = None
        self.findings: list[dict] = []
        self.verifications: dict[str, dict] = {}
        self.new_keys: set[str] = set()
        self._locked_ident: dict | None = None
        self._net_cache: dict = {}
        self._net_cache_lock = threading.RLock()
        self._apply_settings()

    # ----- helpers -----
    @property
    def mode(self) -> str:
        return "raw" if self.npcap else "connect"

    def _ledger(self, event: str, **detail) -> None:
        row = {"time": dt.datetime.now().astimezone().isoformat(), "event": event, **detail}
        target = (self.run_dir / "ledger.jsonl") if self.run_dir else (self.data_dir / "pre-run-ledger.jsonl")
        with open(target, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def _apply_settings(self) -> None:
        if hasattr(self.llm_mgr, "idle_minutes"):
            self.llm_mgr.idle_minutes = self.settings.view()["idle_unload_minutes"]

    def _default_exec(self, argv, elevated, log_path, timeout=1800):
        return run_command(argv, elevated, log_path, timeout, on_proc=self._set_proc)

    def _set_proc(self, proc) -> None:
        self._proc = proc
        if self._cancel.is_set():
            stop_process(proc)

    def _cached(self, key: str, fn, ttl: float = PROBE_CACHE_TTL_S):
        """Reuse network/VPN/Wi-Fi probe results. UI polls /api/state every 1.5s; probes must not re-run that often."""
        with self._net_cache_lock:
            t = time.monotonic()
            hit = self._net_cache.get(key)
            if hit and t - hit[0] < ttl:
                return hit[1]
            v = fn()
            self._net_cache[key] = (time.monotonic(), v)
            return v

    def _arp(self) -> str:
        return self._arp_text if self._arp_text is not None else self._cached("arp", netinfo.read_arp_text)

    def _ssid(self):
        return self._cached("ssid", self._ssid_fn)

    def _vpn(self) -> list[str]:
        return self._cached("vpn", self._vpn_fn)

    def _cand_for_status(self):
        if self.locked_net is not None:
            c = next((c for c in self.candidates if c["cidr"] == str(self.locked_net)), None)
            if c:
                return c
        return self.candidates[0] if self.candidates else None

    def _gateway_ip(self):
        c = self._cand_for_status()
        return c.get("gateway") if c else None

    def home_status(self, cand=None) -> dict:
        cand = cand or self._cand_for_status()
        if cand is None:
            return {"status": "no_network", "reasons": [], "saved": self.homenet.load(), "current": None, "plain": errmod.CATALOG["no_network"]["message"]}
        res = self.homenet.check(netident.identity(cand, self._ssid(), self._arp()))
        res["plain"] = netident.explain_mismatch(res) if res["status"] == "mismatch" else (
            "Matches the home network you saved." if res["status"] == "match" else "No home network saved yet. The first one you confirm is saved.")
        return res

    def _assert_same_network(self) -> None:
        """Before every scan: the PC must still be on the network that was confirmed (Wi-Fi changed? VPN-only? moved?)."""
        li = self._locked_ident
        if li is None:
            return
        fresh = self.candidates if not self._detect_live else netinfo.detect_subnets()
        if not any(c["cidr"] == str(self.locked_net) for c in fresh):
            raise PolicyError("This PC is on a different network than the one you confirmed, so I will not scan. Reconnect to your home network and restart the app.")
        now = self._ssid_fn()
        if li.get("ssid") and now and now != li["ssid"]:
            raise PolicyError(f"You are now on a different network ('{now}' instead of '{li['ssid']}'), so I will not scan. Reconnect and restart the app.")

    def _expire(self) -> None:
        now = self.clock()
        for p in self.proposals.values():
            if p.status == "pending" and now - p.created > PROPOSAL_TTL_S:
                p.status = "expired"
                self._ledger("proposal_expired", id=p.id)

    def allowed_now(self, for_model: bool = True) -> list[str]:
        out = []
        for n, s in ALLOWED_ACTIONS.items():
            if n in ON_DEMAND or (for_model and not s.model_may_propose):
                continue
            if s.kind == "scan" and self.locked_net is None:
                continue
            if n == "inventory_ports" and not self.nmap:
                continue
            if n in self.done or any(r not in self.done for r in s.requires):
                continue
            out.append(n)
        return out

    # ----- subnet gate -----
    def confirm_subnet(self, index: int, typed: str) -> dict:
        with self.lock:
            if self.locked_net is not None:
                raise PolicyError("Subnet is already confirmed for this session. Restart the app to change it.")
            cand = next((c for c in self.candidates if c["index"] == index), None)
            if cand is None:
                raise PolicyError("Pick one of the detected adapters.")
            try:
                net = parse_locked_network(cand["cidr"], self.cfg["scan"]["min_prefix_length"], self.cfg["scan"]["max_prefix_length"])
            except ScopeError as e:
                diaglog.log("WARN", "subnet_rejected", error=str(e))
                raise PolicyError(f"Refusing: {e}") from None
            if typed != str(net):
                raise PolicyError(f"What you typed does not match. Type exactly: {net}")
            ident = netident.identity(cand, self._ssid_fn(), self._arp())
            res = self.homenet.check(ident)
            saved_now = False
            if res["status"] == "mismatch":
                msg = netident.explain_mismatch(res)
                self._ledger("home_network_refused", reason=msg)
                diaglog.log("WARN", "home_network_mismatch", cidr=ident.get("cidr"))
                raise PolicyError(msg)
            if res["status"] == "unsaved":
                self.homenet.save(ident)
                saved_now = True
                self._ledger("home_network_saved", cidr=ident["cidr"], ssid=ident.get("ssid"), automatic_on_first_confirm=True)
                self._net_cache.pop("home", None)
            self._locked_ident = ident
            self.locked_net = net
            self.run_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            self.run_dir = self.runs_dir / self.run_id
            try:
                self.run_dir.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                diaglog.exception("run_folder_write_failed", e, path=str(self.run_dir))
                raise
            self._ledger("subnet_confirmed", cidr=str(net), adapter=cand["alias"], typed_confirmation=True)
            vpn = self._vpn()
            if vpn:
                diaglog.log("WARN", "vpn_detected", adapters=",".join(vpn))
            return {"cidr": str(net), "home_saved_now": saved_now, "vpn": vpn,
                    "warning": ("A VPN looks active (" + ", ".join(vpn) + "). Home devices may be unreachable; turn it off for a complete result.") if vpn else None}

    def save_home(self, index: int, typed: str) -> dict:
        """Replace the saved home network. Needs the same typed confirmation, and only before the session's subnet is locked."""
        with self.lock:
            if self.locked_net is not None:
                raise PolicyError("Restart the app to change your home network.")
            cand = next((c for c in self.candidates if c["index"] == index), None)
            if cand is None:
                raise PolicyError("Pick one of the detected adapters.")
            try:
                net = parse_locked_network(cand["cidr"], self.cfg["scan"]["min_prefix_length"], self.cfg["scan"]["max_prefix_length"])
            except ScopeError as e:
                raise PolicyError(f"Refusing: {e}") from None
            if typed != str(net):
                raise PolicyError(f"What you typed does not match. Type exactly: {net}")
            ident = netident.identity(cand, self._ssid_fn(), self._arp())
            saved = self.homenet.save(ident)
            self._net_cache.clear()
            self._ledger("home_network_saved", cidr=ident["cidr"], ssid=ident.get("ssid"), automatic_on_first_confirm=False)
            return {"saved": saved}

    # ----- proposals -----
    def _plain(self, action: str, **kw) -> str:
        if action == "inventory_discovery":
            if not self.nmap:
                return ("nmap is not installed, so this does not sweep the network. It only reads the address cache already on this PC "
                        f"({self.locked_net}). That lists devices this PC has talked to recently, and it sends no packets. "
                        "Install nmap for a full look. Nothing on any device is changed.")
            return (f"Look for devices on your home network ({self.locked_net}) by sending a few harmless 'are you there?' pings. "
                    "It only looks. It changes nothing on any device.")
        if action == "inventory_ports":
            return (f"Politely check which of the 100 most common 'doors' (ports) answer on the {kw.get('n', 'found')} devices found. "
                    "Read-only. No passwords are tried and nothing is changed.")
        if action == "verify_check":
            return f"Re-check just one door (port {kw['port']}) on one device ({kw['ip']}) to see whether it is still open. Nothing else is touched."
        if action == "download_model":
            return (f"Download the local AI model once (about {kw.get('gb')} GB) from {kw.get('host')} and check its fingerprint before using it. "
                    "This is the only time the app uses the internet. Nothing is scanned.")
        if action == "schedule_reminder":
            return (f"Add a Windows Task Scheduler entry that opens this app every {kw['days']} days at {kw['time']} to show a reminder message. "
                    "It never scans by itself. You can remove it anytime.")
        if action == "remove_reminder":
            return "Remove the re-scan reminder from Windows Task Scheduler."
        return ""

    def _exe_cmd(self) -> tuple[str, str]:
        if getattr(sys, "frozen", False):
            return sys.executable, "--remind"
        return sys.executable, '"' + str(self.app_dir / "main.py") + '" --remind'

    def _make_proposal(self, action: str, args: dict, origin: str) -> Proposal:
        self._expire()
        spec = ALLOWED_ACTIONS.get(action)
        if spec is None:
            if action in FUTURE_ACTIONS:
                raise PolicyError(f"'{action}' belongs to a later stage and is not available in this PoC. Only Stage 1 inventory exists.")
            raise PolicyError(f"'{action}' is not an allowed action.")
        if origin == "model" and not spec.model_may_propose:
            raise PolicyError(f"The model may not propose '{action}'.")
        if not isinstance(args, dict):
            raise PolicyError("Arguments must be an object.")
        extra = set(args) - ({"cidr"} | ALLOWED_ARGS.get(action, set()))
        if extra:
            raise PolicyError(f"Refusing: unexpected argument(s) {sorted(extra)}. The app builds all flags and targets itself.")
        if spec.kind == "scan":
            if self.locked_net is None:
                raise PolicyError("Confirm your subnet first (type it in the box).")
            if "cidr" in args and args["cidr"] != str(self.locked_net):
                raise PolicyError(f"Refusing: proposed subnet '{args['cidr']}' is not the confirmed subnet {self.locked_net}.")
            if not self.nmap and action != "inventory_discovery":
                raise PolicyError("nmap is not installed, so this step cannot run. Install nmap from https://nmap.org/download.html and restart. Finding devices can still use the address cache.")
            self._assert_same_network()
        elif "cidr" in args:
            raise PolicyError("That action takes no subnet.")
        if action in self.done:
            raise PolicyError(f"'{action}' already ran in this session.")
        missing = [r for r in spec.requires if r not in self.done]
        if missing:
            raise PolicyError(f"Out of order: '{action}' needs {missing[0]} first.")
        finding = None
        if action == "verify_check":
            finding = next((f for f in self.findings if f["id"] == args.get("finding_id")), None)
            if finding is None or not finding.get("verifiable"):
                raise PolicyError("That item cannot be re-checked on its own.")
            if finding["device_ip"] not in self.discovered:
                raise PolicyError("That device was not found by the discovery step, so it cannot be re-checked.")
        for p in self.proposals.values():
            if p.status == "pending":
                p.status = "declined"
                self._ledger("proposal_superseded", id=p.id)
        pid = secrets.token_hex(6)
        targets: list[str] = []
        argv: list[str] = []
        meta: dict = {}
        plain = ""
        if action == "inventory_discovery":
            if not self.nmap:
                argv = ["arp", "-a"]
                targets = [f"{self.locked_net} (address cache on this PC only)"]
                display = "arp -a"
                plain = self._plain(action)
            else:
                argv = build_argv(action, self.nmap, self.locked_net, self.run_dir, self.cfg["scan"], self.mode)
                targets = [f"{self.locked_net} ({self.locked_net.num_addresses} addresses)"]
                check_argv(argv, self.locked_net, self.run_dir, self.nmap)
                display = subprocess.list2cmdline(argv)
                plain = self._plain(action)
        elif action == "inventory_ports":
            if not self.discovered:
                raise PolicyError("Discovery found no hosts to scan.")
            targets = require_targets(self.locked_net, self.discovered)
            tf = self.run_dir / "targets.txt"
            tf.write_text("\n".join(targets) + "\n", encoding="utf-8")
            argv = build_argv(action, self.nmap, self.locked_net, self.run_dir, self.cfg["scan"], self.mode, tf)
            check_argv(argv, self.locked_net, self.run_dir, self.nmap)
            display = subprocess.list2cmdline(argv)
            plain = self._plain(action, n=len(targets))
        elif action == "verify_check":
            argv = build_argv(action, self.nmap, self.locked_net, self.run_dir, self.cfg["scan"], self.mode, single=(finding["device_ip"], finding["port"]), tag=pid)
            check_argv(argv, self.locked_net, self.run_dir, self.nmap)
            targets = [f"{finding['device_ip']}:{finding['port']}"]
            display = subprocess.list2cmdline(argv)
            plain = self._plain(action, ip=finding["device_ip"], port=finding["port"])
            meta = {"finding_id": finding["id"], "title": finding["title"]}
        elif action == "download_model":
            info = self.llm_mgr.download_info()
            if not info:
                raise PolicyError("No model download is needed.")
            display = f"Download {info['file']} (~{info['size_gb']} GB) from {info['host']}, then verify SHA-256 {info['sha256'][:16]}... before use"
            targets = [info["host"]]
            plain = self._plain(action, gb=info["size_gb"], host=info["host"])
        elif action == "schedule_reminder":
            rcfg = self.settings.view()["reminder"]
            days, tm = args.get("every_days", rcfg["every_days"]), args.get("time", rcfg["time"])
            try:
                remmod.validate(days, tm)
            except ValueError as e:
                raise PolicyError(str(e)) from None
            rd = self.data_dir / "reminder"
            rd.mkdir(exist_ok=True)
            xml = rd / (remmod.TASK_NAME + ".xml")
            cmd, cargs = self._exe_cmd()
            xml.write_text(remmod.build_task_xml(cmd, cargs, days, tm), encoding="utf-16")
            argv = remmod.create_argv(xml)
            remmod.check_argv(argv, self.data_dir)
            display = subprocess.list2cmdline(argv)
            targets = [remmod.TASK_NAME]
            plain = self._plain(action, days=days, time=tm)
            meta = {"every_days": days, "time": tm, "xml": str(xml)}
        else:  # remove_reminder
            argv = remmod.delete_argv()
            remmod.check_argv(argv, self.data_dir)
            display = subprocess.list2cmdline(argv)
            targets = [remmod.TASK_NAME]
            plain = self._plain(action)
        scan_mode = "arp" if argv == ["arp", "-a"] else self.mode
        prop = Proposal(pid, action, argv, display, str(self.locked_net) if self.locked_net else "", targets, scan_mode, origin,
                        self.clock(), spec.elevatable and bool(self.nmap) and self.npcap and sys.platform == "win32", plain=plain, meta=meta)
        if self._vpn() and spec.kind == "scan":
            prop.meta["vpn"] = self._vpn()
        self.proposals[pid] = prop
        self._ledger("proposal_created", id=pid, action=action, origin=origin, command=display)
        return prop

    # ----- model setup card (installer-first) -----
    def setup_plan(self) -> dict:
        fn = getattr(self.llm_mgr, "plan", None)
        return fn() if fn else {"available": False}

    def accept_model(self, model_id: str) -> dict:
        """User accepted the recommendation or picked another model. Records the choice, then (if the file is
        missing) creates the usual gated download proposal: nothing is downloaded until Approve is clicked."""
        with self.lock:
            self.llm_mgr.set_choice(model_id)
            self._ledger("model_choice", model_id=model_id)
            info = self.llm_mgr.download_info()
            prop = self._make_proposal("download_model", {}, "user_setup").view(self.clock()) if info else None
            return {"proposal": prop, "llm": {"state": self.llm_mgr.state, "message": self.llm_mgr.message}}

    def propose_next(self) -> dict | None:
        """Rules-based suggestion (no model). Also the fallback if the model is down."""
        with self.lock:
            if self.llm_mgr.download_info() and self.llm_mgr.state == "model_missing":
                return self._make_proposal("download_model", {}, "rules").view(self.clock())
            for n in self.allowed_now(for_model=True):
                return self._make_proposal(n, {}, "rules").view(self.clock())
            return None

    def decline(self, pid: str) -> None:
        with self.lock:
            p = self.proposals.get(pid)
            if not p or p.status != "pending":
                raise PolicyError("No such pending proposal.")
            p.status = "declined"
            self._ledger("proposal_declined", id=pid, action=p.action)

    def approve(self, pid: str, elevated: bool = False) -> dict:
        with self.lock:
            self._expire()
            p = self.proposals.get(pid)
            if not p or p.status != "pending":
                raise PolicyError("That proposal is no longer pending (declined, expired or already run).")
            spec = ALLOWED_ACTIONS[p.action]
            if spec.kind == "scan":
                if self.locked_net is None:
                    raise PolicyError("Subnet not confirmed.")
                if p.action in self.done or any(r not in self.done for r in spec.requires):
                    raise PolicyError("Out of order.")
                self._assert_same_network()
                if p.argv == ["arp", "-a"]:
                    if self.nmap:
                        raise PolicyError("nmap is installed, so the address-cache fallback is not used.")
                else:
                    check_argv(p.argv, self.locked_net, self.run_dir, self.nmap)
            elif p.action in ("schedule_reminder", "remove_reminder"):
                remmod.check_argv(p.argv, self.data_dir)
            if elevated and not p.elevation_available:
                raise PolicyError("Elevation is not available for this step.")
            if self.job.get("status") == "running":
                raise PolicyError("Another step is still running.")
            p.status = "running"
            self._ledger("proposal_approved", id=pid, action=p.action, elevated=bool(elevated), command=p.display)
            if spec.kind == "setup":
                if p.action == "download_model":
                    self._start_job("Downloading model", lambda: self._do_download(p))
                else:
                    self._start_job(spec.title, lambda: self._do_reminder(p))
            else:
                self._start_job(spec.title, lambda: self._do_scan(p, bool(elevated)), estimate=self._estimate(p), cancellable=True, elevated=bool(elevated))
            return p.view(self.clock())

    # ----- jobs -----
    def _previous_seconds(self, action: str):
        for d in sorted([d for d in self.runs_dir.iterdir() if d.is_dir() and d.name < (self.run_id or "~")], reverse=True)[:3]:
            try:
                for line in reversed((d / "ledger.jsonl").read_text(encoding="utf-8").splitlines()):
                    r = json.loads(line)
                    if r.get("event") == "nmap_finished" and r.get("action") == action and r.get("exit_code") == 0:
                        return float(r["seconds"])
            except (OSError, ValueError, KeyError):
                continue
        return None

    def _estimate(self, p: Proposal) -> dict:
        """Rough time estimate shown with the progress bar. Uses your last scan if there is one, else a plain guess."""
        prev = self._previous_seconds(p.action)
        if prev:
            return {"seconds": max(5, int(prev * 1.2)), "basis": "your last scan"}
        n = len(self.discovered)
        guess = {"inventory_discovery": max(20, self.locked_net.num_addresses // 4) if self.locked_net else 30, "inventory_ports": 15 + 3 * n, "verify_check": 8}.get(p.action, 30)
        return {"seconds": int(guess), "basis": "a rough guess"}

    def _start_job(self, label: str, fn, estimate: dict | None = None, cancellable: bool = False, elevated: bool = False) -> None:
        self._cancel.clear()
        self._proc = None
        self.job = {"status": "running", "label": label, "started": self.clock(), "progress": None, "error": None,
                    "estimate": estimate, "cancellable": cancellable, "elevated": elevated}

        def runner():
            try:
                fn()
                with self.lock:
                    self.job["status"] = "done"
            except Cancelled:
                with self.lock:
                    self.job.update(status="cancelled")
            except Exception as e:  # shown to the user, never swallowed silently
                with self.lock:
                    self.job.update(status="error", error=str(e)[:500])
                    self._ledger("job_error", label=label, error=str(e)[:500])
                    diaglog.exception("job_error", e, label=label)
        threading.Thread(target=runner, daemon=True).start()

    def cancel(self) -> dict:
        """Stop a running scan: ends the nmap child process. Elevated (UAC) scans cannot be stopped from here; the scan is read-only and ends by itself."""
        with self.lock:
            j = self.job
            if j.get("status") != "running" or not j.get("cancellable"):
                raise PolicyError("There is no scan to cancel right now.")
            if j.get("elevated"):
                return {"cancelled": False, "reason": "This scan was started with administrator permission, so Windows does not let this app stop it. It is read-only and will end by itself; you can also end nmap in Task Manager."}
            self._cancel.set()
            proc = self._proc
        stop_process(proc)
        diaglog.log("INFO", "cancel_kill", result="requested", pid=getattr(proc, "pid", None))
        return {"cancelled": True}

    def _progress(self, phase, done, total):
        with self.lock:
            self.job["progress"] = {"phase": phase, "done": done, "total": total}

    def _do_download(self, p: Proposal) -> None:
        self.llm_mgr.download(self._progress)
        p.status = "done"
        self.llm_mgr.start()
        self._ledger("model_ready")

    def _do_reminder(self, p: Proposal) -> None:
        runner = self._setup_runner
        if runner is None:
            if sys.platform != "win32":
                p.status = "error"
                raise PolicyError("Scheduled reminders are only supported on Windows.")
            runner = winproc.run
        remmod.check_argv(p.argv, self.data_dir)
        cp = runner(p.argv, capture_output=True, text=True, timeout=60, shell=False)
        if cp.returncode != 0:
            p.status = "error"
            raise PolicyError("Windows Task Scheduler refused: " + ((cp.stderr or cp.stdout or "")[:200]))
        on = p.action == "schedule_reminder"
        self.settings.set_reminder(enabled=on, **({"every_days": p.meta["every_days"], "time": p.meta["time"]} if on else {}))
        self._ledger("reminder_enabled" if on else "reminder_removed")
        p.status = "done"

    def _do_scan(self, p: Proposal, elevated: bool) -> None:
        if p.argv == ["arp", "-a"]:
            try:
                self._do_arp(p)
            except PolicyError:
                p.status = "error"
                raise
            return
        t0 = self.clock()
        try:
            rc = self.executor(p.argv, elevated, self.run_dir / f"{p.action}-{p.id}.log" if p.action == "verify_check" else self.run_dir / f"{p.action}.log")
        except PolicyError:
            p.status = "error"
            raise
        secs = round(self.clock() - t0, 1)
        if self._cancel.is_set():
            p.status = "cancelled"
            self._ledger("scan_cancelled", action=p.action, seconds=secs)
            raise Cancelled()
        self._ledger("nmap_finished", action=p.action, exit_code=rc, seconds=secs, elevated=elevated)
        diaglog.log("INFO" if rc == 0 else "ERROR", "stage_command", action=p.action, exit_code=rc, seconds=secs, elevated=elevated)
        if p.action == "verify_check":
            xml = Path(p.argv[p.argv.index("-oX") + 1])
        else:
            xml = self.run_dir / ("discovery.xml" if p.action == "inventory_discovery" else "ports.xml")
        if rc != 0 or not xml.is_file():
            p.status = "error"
            raise PolicyError(f"nmap exited with code {rc} and no results file. See {p.action}.log in the run folder.")
        if p.action == "verify_check":
            self._after_verify(p, xml)
            return
        with self.lock:
            self.done.add(p.action)
            p.status = "done"
        self._after_scan(p.action)

    def _after_verify(self, p: Proposal, xml: Path) -> None:
        f = next((x for x in self.findings if x["id"] == p.meta["finding_id"]), None)
        hosts = inv.parse_nmap_xml(xml)
        still = bool(f) and any(h["ip"] == f["device_ip"] and any(pp["port"] == f["port"] for pp in h["ports"]) for h in hosts)
        result = "still_open" if still else "verified_closed"
        with self.lock:
            self.verifications[p.meta["finding_id"]] = {"result": result, "at": dt.datetime.now().astimezone().isoformat(timespec="seconds")}
            self.findings = findmod.derive_findings(self.inventory, self.verifications)
            p.status = "done"
        (self.run_dir / "verifications.json").write_text(json.dumps(self.verifications, indent=2), encoding="utf-8")
        self._ledger("verify_result", finding=p.meta["finding_id"], result=result)

    def _do_arp(self, p: Proposal) -> None:
        """Approved no-nmap fallback: read this PC's ARP cache. Sends no packets."""
        t0 = self.clock()
        if p.argv != ["arp", "-a"]:
            p.status = "error"
            raise PolicyError("Refusing: the no-nmap fallback may only run arp -a.")
        self._assert_same_network()
        text = self._arp_text if self._arp_text is not None else netinfo.read_arp_text()
        (self.run_dir / "arp.txt").write_text(text or "", encoding="utf-8", errors="replace")
        if self._cancel.is_set():
            p.status = "cancelled"
            self._ledger("scan_cancelled", action=p.action, seconds=round(self.clock() - t0, 1))
            raise Cancelled()
        self._ledger("arp_fallback_finished", action=p.action, seconds=round(self.clock() - t0, 1))
        diaglog.log("INFO", "arp_fallback", seconds=round(self.clock() - t0, 1))
        with self.lock:
            self.done.add(p.action)
            p.status = "done"
        self._after_scan(p.action, arp_only=True)

    def _after_scan(self, action: str, arp_only: bool = False) -> None:
        disc = [] if arp_only or not (self.run_dir / "discovery.xml").is_file() else inv.parse_nmap_xml(self.run_dir / "discovery.xml")
        ports = inv.parse_nmap_xml(self.run_dir / "ports.xml") if (self.run_dir / "ports.xml").is_file() else []
        arp_text = self._arp_text if self._arp_text is not None else netinfo.read_arp_text()
        arp = inv.parse_arp_table(arp_text, self.locked_net)
        with self.lock:
            if disc:
                self.discovered = [h["ip"] for h in disc if h["state"] == "up"]
            elif arp_only:
                self.discovered = [a["ip"] for a in arp]
        known = {}
        kp = self.data_dir / "known-devices.json"
        if kp.is_file():
            try:
                known = json.loads(kp.read_text(encoding="utf-8"))
            except ValueError:
                known = {}
        prev = self._previous_inventory()
        local = self._local_ips if self._local_ips is not None else netinfo.local_ipv4s(self.candidates)
        cur = inv.build_inventory(self.run_id, str(self.locked_net), disc, ports, arp, local, known, prev)
        d = inv.diff_inventory(cur, prev)
        (self.run_dir / "inventory.json").write_text(json.dumps(cur, indent=2), encoding="utf-8")
        (self.run_dir / "diff.json").write_text(json.dumps(d, indent=2), encoding="utf-8")
        env = {"run_id": self.run_id, "time_local": dt.datetime.now().astimezone().isoformat(), "hardware": {**netinfo.hardware_info(), "detected": hardware.detect(self.data_dir)},
               "is_admin": netinfo.is_admin(), "nmap": self.nmap, "npcap": self.npcap, "scan_mode": "arp" if arp_only else self.mode, "subnet": str(self.locked_net),
               "llm": self.llm_mgr.describe(), "scan_cfg": self.cfg["scan"]}
        (self.run_dir / "env.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
        tpl = self.app_dir / "prompts" / "feedback-template.md"
        if tpl.is_file():
            (self.run_dir / "feedback.md").write_text(tpl.read_text(encoding="utf-8").replace("{{RUN_ID}}", self.run_id), encoding="utf-8")
        new_keys = self.devices.update_from_inventory(cur, self._gateway_ip())
        with self.lock:
            self.inventory, self.diff = cur, d
            self.new_keys |= new_keys
            self.findings = findmod.derive_findings(cur, self.verifications)
        (self.run_dir / "findings.json").write_text(json.dumps(self.findings, indent=2), encoding="utf-8")
        builtin = inv.plain_summary(cur, d, limited=arp_only)
        wrote_model = False
        client = self.llm_mgr.client
        if self.cfg.get("auto_summarize", True) and client is not None and getattr(client, "name", "") != "stub":
            self.job["label"] = "Writing summary with the local model"
            try:
                self._summarize()
                wrote_model = True
            except Exception as e:
                self._ledger("summary_fallback", error=str(e)[:300])
        if not wrote_model:
            self._store_summary(builtin)

    def _previous_inventory(self):
        dirs = sorted([d for d in self.runs_dir.iterdir() if d.is_dir() and d.name < (self.run_id or "") and (d / "inventory.json").is_file()], reverse=True)
        if not dirs:
            return None
        try:
            return json.loads((dirs[0] / "inventory.json").read_text(encoding="utf-8"))
        except ValueError:
            return None

    # ----- model prompts -----
    def _compact_inventory(self, limit: int) -> str:
        if not self.inventory:
            return "[]"
        rows = []
        for d in self.inventory["devices"][:limit]:
            rows.append({"ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"], "hostname": d["hostname"], "label": d["label"], "this_pc": d["is_this_pc"],
                         "status": d["status"], "ports": [f"{p['proto']}/{p['port']}({p['service']})" if p.get("service") else f"{p['proto']}/{p['port']}" for p in d["open_ports"]]})
        s = json.dumps(rows, separators=(",", ":"))
        if len(self.inventory["devices"]) > limit:
            s += f"  (only first {limit} of {len(self.inventory['devices'])} shown)"
        return s

    def _summarize(self) -> None:
        client = self.llm_mgr.client
        if client is None:
            raise PolicyError("The local model is not ready.")
        if hasattr(self.llm_mgr, "touch"):
            self.llm_mgr.touch()
        tpl = (self.app_dir / "prompts" / "stage1-summarize.md").read_text(encoding="utf-8")
        scan_text = "host discovery only (nmap -sn)" + (" plus TCP connect scan of top 100 ports" if "inventory_ports" in self.done else "")
        prompt = (tpl.replace("{{SUBNET}}", str(self.locked_net)).replace("{{SCAN_FLAGS}}", scan_text)
                  .replace("{{PORTS_PRESENT}}", str(bool(self.inventory and self.inventory["port_data_present"])))
                  .replace("{{DIFF_JSON}}", json.dumps(self.diff, separators=(",", ":")))
                  .replace("{{INVENTORY_JSON}}", self._compact_inventory(int(self.cfg.get("max_devices_in_prompt", 80)))))
        (self.run_dir / "model-prompt.txt").write_text(prompt, encoding="utf-8")
        t0 = self.clock()
        text = client.chat([{"role": "user", "content": prompt}], json_mode=False, max_tokens=2000)
        (self.run_dir / "summary.md").write_text(text, encoding="utf-8")
        (self.run_dir / "model-meta.json").write_text(json.dumps({"backend": client.name, "seconds": round(self.clock() - t0, 1)}), encoding="utf-8")
        labels = llmmod.parse_model_json(text)
        if isinstance(labels.get("devices"), list):
            (self.run_dir / "labels.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
        self._store_summary(text)
        self._ledger("model_summary", seconds=round(self.clock() - t0, 1))

    def _store_summary(self, text: str) -> None:
        (self.run_dir / "summary.md").write_text(text, encoding="utf-8")
        with self.lock:
            self.summary = text
            self.history.append({"role": "assistant", "content": text})

    def summarize(self) -> None:
        with self.lock:
            if not self.inventory:
                raise PolicyError("Run discovery first.")
            if self.job.get("status") == "running":
                raise PolicyError("Another step is still running.")
            self._start_job("Writing summary with the local model", self._summarize)

    # ----- chat -----
    def chat(self, text: str) -> dict:
        text = (text or "").strip()[:1000]
        if not text:
            raise PolicyError("Say something first.")
        with self.lock:
            self.history.append({"role": "user", "content": text})
            client = self.llm_mgr.client
        notes: list[str] = []
        reply = ""
        action = None
        if client is None:
            if getattr(self.llm_mgr, "state", "") == "unloaded" and hasattr(self.llm_mgr, "ensure_loaded"):
                self.llm_mgr.ensure_loaded()
                reply = "The model was asleep to save memory. I am waking it now; ask again in a moment. The Next step button works meanwhile."
            else:
                reply = f"The local model is not ready ({self.llm_mgr.message}). You can still use the 'Next step' button."
        else:
            if hasattr(self.llm_mgr, "touch"):
                self.llm_mgr.touch()
            sys_prompt = (self.app_dir / "prompts" / "chat_system.md").read_text(encoding="utf-8")
            sys_prompt = (sys_prompt.replace("{{LOCKED_SUBNET}}", str(self.locked_net) if self.locked_net else "NOT CONFIRMED YET")
                          .replace("{{DONE}}", ", ".join(sorted(self.done)) or "nothing yet")
                          .replace("{{ALLOWED_NOW}}", ", ".join(self.allowed_now()) or "none right now")
                          .replace("{{INVENTORY_JSON}}", self._compact_inventory(40)))
            msgs = [{"role": "system", "content": sys_prompt}] + self.history[-12:]
            try:
                raw = client.chat(msgs, json_mode=True, max_tokens=700)
            except llmmod.LLMError as e:
                raw = ""
                reply = f"Model error: {e}"
                diaglog.log("ERROR", "llm_chat_failed", error=str(e)[:300])
            parsed = llmmod.parse_model_json(raw)
            if parsed:
                reply = inv.clean(parsed.get("reply"), 1500) if parsed.get("reply") is not None else reply
                action = parsed.get("action")
            elif raw:
                reply = inv.clean(raw, 1500) or ""
                diaglog.log("WARN", "llm_invalid_json", detail="model reply was not a JSON object")
        proposal = None
        if action:
            with self.lock:
                try:
                    if not isinstance(action, dict) or not isinstance(action.get("name"), str):
                        raise PolicyError("The model's action was not in the expected shape.")
                    proposal = self._make_proposal(action["name"], action.get("args") or {}, "model").view(self.clock())
                except PolicyError as e:
                    notes.append(f"The app refused the model's suggested action: {e}")
                    self._ledger("model_action_refused", action=str(action)[:200], reason=str(e))
                    diaglog.log("WARN", "llm_allowlist_rejection", reason=str(e)[:300])
        with self.lock:
            self.history.append({"role": "assistant", "content": reply or "(no text)"})
        return {"reply": reply or "", "notes": notes, "proposal": proposal, "chips": self._chips()}

    # ----- results zip -----
    def collect(self, redact: bool = False) -> str:
        if not self.run_dir:
            raise PolicyError("No run yet.")
        out_dir = self.data_dir / "results"
        try:
            out_dir.mkdir(exist_ok=True)
        except OSError as e:
            diaglog.exception("zip_export_failed", e, redacted=redact)
            raise PolicyError("The results zip could not be saved.") from None
        rx = re.compile(r"(?i)\b([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}\b")
        zpath = out_dir / f"results-{self.run_id}{'-redacted' if redact else ''}.zip"
        manifest = []
        try:
            zf = zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED)
        except OSError as e:
            diaglog.exception("zip_export_failed", e, redacted=redact)
            raise PolicyError("The results zip could not be saved.") from None
        with zf as z:
            for f in sorted(self.run_dir.iterdir()):
                if not f.is_file():
                    continue
                data = f.read_bytes()
                if redact and f.suffix in (".json", ".xml", ".txt", ".md", ".jsonl", ".log"):
                    data = rx.sub(r"\1:xx:xx:xx", data.decode("utf-8", "replace")).encode("utf-8")
                z.writestr(f.name, data)
                manifest.append(f"{hashlib.sha256(data).hexdigest()}  {f.name}")
            z.writestr("MANIFEST.sha256", "\n".join(manifest) + "\n")
        self.last_zip = str(zpath)
        self._ledger("results_zipped", path=str(zpath), redacted=redact)
        diaglog.log("INFO", "results_zipped", redacted=redact)
        return str(zpath)

    # ----- UI state -----
    def setup_checks(self) -> list[dict]:
        w2 = netinfo.webview2_present()
        return [
            {"id": "nmap", "ok": bool(self.nmap), "label": "nmap",
             "detail": self.nmap or "not installed. A full sweep needs nmap. Until then, Approve the address-cache card (fewer devices, no packets sent).",
             "link": "https://nmap.org/download.html"},
            {"id": "npcap", "ok": self.npcap, "label": "Npcap (optional, better host discovery)",
             "detail": "found" if self.npcap else "not installed. Home Castle does not bundle Npcap. Scans stay unprivileged and find fewer devices.",
             "link": "https://nmap.org/download.html"},
            {"id": "webview2", "ok": w2 is not False, "label": "Edge WebView2",
             "detail": {True: "found", False: "not installed. The app window needs it. Install the Evergreen runtime, then restart. Windows 11 usually already has it.", None: "not checked on this system"}[w2],
             "link": "https://developer.microsoft.com/microsoft-edge/webview2/"},
            {"id": "model", "ok": self.llm_mgr.client is not None, "label": "Local model",
             "detail": f"{self.llm_mgr.state}: {self.llm_mgr.message}", "link": None},
        ]

    def steps(self) -> list[dict]:
        """The short app checklist (setup, subnet, discovery...). Shown under the stage tracker as 'what is next'."""
        def st(ok, cur=False):
            return "done" if ok else ("current" if cur else "todo")
        s = self.locked_net is not None
        return [
            {"id": "setup", "label": "nmap installed" if self.nmap else "nmap missing (limited look available)", "status": "done" if self.nmap else "todo"},
            {"id": "subnet", "label": "Confirm subnet", "status": st(s, not s)},
            {"id": "discovery", "label": "Find devices", "status": st("inventory_discovery" in self.done, s and "inventory_discovery" not in self.done)},
            {"id": "ports", "label": "Common ports (optional)" if self.nmap else "Common ports (needs nmap)",
             "status": st("inventory_ports" in self.done, bool(self.nmap) and "inventory_discovery" in self.done and "inventory_ports" not in self.done)},
            {"id": "summary", "label": "Summary", "status": st(self.summary is not None, "inventory_discovery" in self.done and self.summary is None)},
            {"id": "feedback", "label": "Feedback + zip", "status": st(self.last_zip is not None, self.summary is not None)},
        ]

    def stages(self) -> list[dict]:
        """The six hardening stages: done / current / locked. Only Stage 1 is built; Stage 6 unlocks once there is a previous run to compare."""
        inv_done = "inventory_discovery" in self.done
        has_prev = bool(self.diff and self.diff.get("has_previous"))
        later = "Coming in a later version"
        return [
            {"n": 1, "id": "inventory", "label": "Inventory", "status": "done" if inv_done else "current", "hint": "Find what is on your network"},
            {"n": 2, "id": "exposures", "label": "Exposures", "status": "locked", "hint": later},
            {"n": 3, "id": "segmentation", "label": "Segmentation", "status": "locked", "hint": later},
            {"n": 4, "id": "config", "label": "Config hardening", "status": "locked", "hint": later},
            {"n": 5, "id": "verification", "label": "Verification", "status": "locked", "hint": "One-item re-checks already work on each finding"},
            {"n": 6, "id": "differential", "label": "Differential", "status": "done" if (inv_done and has_prev) else "locked",
             "hint": "What changed since last time" if has_prev else "Needs a second run to compare"},
        ]

    # ----- names, status, chips -----
    def _name_of(self, ip, mac, fallback):
        e = self.devices.get("mac:" + mac) if mac else None
        return (e or {}).get("nickname") or fallback or ip

    def annotated(self):
        return self.devices.annotate(self.inventory, self._gateway_ip(), self.new_keys)

    def _chips(self) -> list[dict]:
        ann = self.annotated()
        with self.lock:
            pending = any(p.status == "pending" for p in self.proposals.values())
        return chipsmod.suggest({"has_subnet": self.locked_net is not None, "done": sorted(self.done), "has_inventory": bool(self.inventory),
                                 "findings": len(self.findings), "spotlight": len(self.devices.spotlight(ann)), "summary": self.summary is not None,
                                 "llm_ready": self.llm_mgr.client is not None, "pending": pending,
                                 "has_previous": bool(self.diff and self.diff.get("has_previous")), "error": self.job.get("status") == "error"})

    def status(self) -> dict:
        st = self.llm_mgr.state
        dot = "green" if st == "ready" else ("red" if st == "error" else "amber")
        msg = self.llm_mgr.message or ""
        if st == "ready" and "FAILED" in msg:
            dot = "amber"
        label = {"ready": "Model ready", "starting": "Model loading", "unloaded": "Model asleep (wakes when you chat)", "needs_setup": "Model needs setup",
                 "model_missing": "Model not downloaded", "error": "Model problem"}.get(st, st)
        net = self._cached("netblock", lambda: self.home_status())
        cand = self._cand_for_status()
        downloading = self.job.get("status") == "running" and self.job.get("label") == "Downloading model"
        out = {"model": {"dot": dot, "label": label, "state": st, "can_restart": hasattr(self.llm_mgr, "restart")},
               "tools": {"nmap": bool(self.nmap), "npcap": bool(self.npcap), "mode": "Npcap (full discovery)" if self.npcap else "basic (unprivileged)"},
               "network": {"ssid": (net.get("current") or {}).get("ssid"), "cidr": (cand or {}).get("cidr"), "adapter": (cand or {}).get("alias"),
                           "home": {"status": net["status"], "reasons": net.get("reasons", []), "plain": net.get("plain")}, "vpn": self._vpn()},
               "offline": {"offline": not downloading, "label": "Offline: nothing leaves this PC" if not downloading else "Online: downloading the model (the only time the internet is used)"}}
        if st == "error":
            out["model"]["friendly"] = errmod.friendly(msg)
        return out

    def selfcheck(self) -> dict:
        try:
            probe = self.data_dir / ".write-test"
            probe.write_text("x")
            probe.unlink()
            writable = True
        except OSError:
            writable = False
        free = hardware.free_disk_bytes(self.data_dir)
        net = self.home_status()
        facts = {"nmap": self.nmap, "npcap": self.npcap, "model_state": self.llm_mgr.state, "model_message": self.llm_mgr.message,
                 "subnets_found": bool(self.candidates), "home_status": net["status"], "vpn": self._vpn(),
                 "disk_free_gb": round(free / 1e9, 1) if free is not None else None, "data_writable": writable,
                 "loopback_only": getattr(self, "bound_host", "127.0.0.1") == "127.0.0.1",
                 "webview2": netinfo.webview2_present()}
        out = errmod.self_check(facts)
        lp = diaglog.log_path()
        out["log_path"] = str(lp) if lp else str(self.data_dir / "logs" / "app.log")
        out["rows"].append({"id": "log", "level": "ok", "label": "Diagnostic log",
                            "plain": "Send this file if something went wrong: " + out["log_path"],
                            "next_step": None, "link": None, "detail": out["log_path"]})
        return out

    # ----- QoL actions -----
    def set_settings(self, patch: dict) -> dict:
        try:
            out = self.settings.update(patch)
        except settmod.SettingsError as e:
            raise PolicyError(str(e)) from None
        self._ledger("settings_changed", keys=sorted(patch))
        self._apply_settings()
        return out

    def device_update(self, key: str, nickname=None, type=None, known=None) -> dict:
        try:
            e = self.devices.set(str(key), nickname=nickname, type=type, known=known)
        except ValueError as ex:
            raise PolicyError(str(ex)) from None
        self._ledger("device_updated")
        return e

    def _find(self, fid: str) -> dict:
        f = next((x for x in self.findings if x["id"] == fid), None)
        if f is None:
            raise PolicyError("I do not know that item any more. Run the scan again.")
        return f

    def explain(self, fid: str, level: str = "simpler") -> dict:
        f = self._find(fid)
        client = self.llm_mgr.client
        text, source = "", "built-in"
        if client is not None:
            if hasattr(self.llm_mgr, "touch"):
                self.llm_mgr.touch()
            ann = self.annotated()
            name = next((d["display_name"] for d in (ann or {"devices": []})["devices"] if d["ip"] == f["device_ip"]), None)
            tpl = (self.app_dir / "prompts" / "finding-explain.md").read_text(encoding="utf-8")
            try:
                text = findmod.clean_model_text(client.chat([{"role": "user", "content": findmod.explain_prompt(tpl, f, name, level)}], json_mode=False, max_tokens=300))
                source = "local model" if text else "built-in"
            except llmmod.LLMError:
                text = ""
        return {"finding_id": fid, "text": text or f["simple"], "source": source if text else "built-in"}

    def verify(self, fid: str) -> dict:
        with self.lock:
            return self._make_proposal("verify_check", {"finding_id": fid}, "user").view(self.clock())

    def reminder_propose(self, every_days=None, time=None) -> dict:
        args = {k: v for k, v in (("every_days", every_days), ("time", time)) if v is not None}
        with self.lock:
            return self._make_proposal("schedule_reminder", args, "user").view(self.clock())

    def reminder_remove(self) -> dict:
        with self.lock:
            return self._make_proposal("remove_reminder", {}, "user").view(self.clock())

    def model_practice(self) -> dict:
        """Built-in offline model. No download and no GPU. The allowlist and Approve cards stay in force."""
        fn = getattr(self.llm_mgr, "use_practice", None)
        if fn is None:
            self.llm_mgr.client = llmmod.StubClient()
            self.llm_mgr.state = "ready"
            self.llm_mgr.message = "practice mode (no real model, nothing downloaded)"
            out = {"state": self.llm_mgr.state, "message": self.llm_mgr.message}
        else:
            out = fn()
        self._ledger("practice_mode")
        return out

    def model_restart(self) -> dict:
        fn = getattr(self.llm_mgr, "restart", None)
        if fn is None:
            raise PolicyError("This model backend cannot be restarted from here.")
        fn()
        return {"state": self.llm_mgr.state}

    def history_list(self) -> list[dict]:
        return histmod.list_runs(self.runs_dir)

    def history_open(self, run_id: str) -> dict:
        try:
            r = histmod.open_run(self.runs_dir, run_id)
        except ValueError as e:
            raise PolicyError(str(e)) from None
        ann = self.devices.annotate(r["inventory"], None, set())
        return {"run_id": run_id, "inventory": ann, "findings": findmod.derive_findings(r["inventory"], r["verifications"]),
                "changes": histmod.describe_diff(r["diff"], self._name_of), "summary": r["summary"], "folder": r["folder"]}

    def report(self, run_id: str | None = None, mask: bool = False) -> dict:
        run_id = run_id or self.run_id
        if not run_id:
            raise PolicyError("No results to put in a report yet.")
        try:
            r = histmod.open_run(self.runs_dir, run_id)
        except ValueError as e:
            raise PolicyError(str(e)) from None
        ann = self.devices.annotate(r["inventory"], None, set())
        fnd = findmod.derive_findings(r["inventory"], r["verifications"] or (self.verifications if run_id == self.run_id else None))
        html_text = reportmod.build_report(ann, r["diff"], fnd, r["summary"], self.homenet.load(), mask=bool(mask), name_lookup=self._name_of)
        path = Path(r["folder"]) / ("report-masked.html" if mask else "report.html")
        try:
            path.write_text(html_text, encoding="utf-8")
        except OSError as e:
            diaglog.exception("report_write_failed", e, masked=bool(mask))
            raise PolicyError("The report could not be saved.") from None
        self._ledger("report_written", path=str(path), masked=bool(mask))
        diaglog.log("INFO", "report_written", masked=bool(mask))
        return {"path": str(path), "masked": bool(mask)}

    def audit(self) -> list[dict]:
        return auditlog.render(self.runs_dir, self.data_dir)

    # ----- UI state -----
    def state(self) -> dict:
        if hasattr(self.llm_mgr, "maybe_unload"):
            self.llm_mgr.maybe_unload(busy=self.job.get("status") == "running")
        ann = self.annotated()
        with self.lock:
            self._expire()
            now = self.clock()
            pend = [p.view(now) for p in self.proposals.values() if p.status == "pending"]
            job = dict(self.job)
            if "started" in job:
                job["elapsed_s"] = int(now - job["started"])
            if job.get("status") == "error":
                job["friendly"] = errmod.friendly(job.get("error"))
            findings_now = list(self.findings)
        return {"setup": self.setup_checks(), "stages": self.stages(), "steps": self.steps(), "candidates": self.candidates,
                "locked_subnet": str(self.locked_net) if self.locked_net else None, "mode": self.mode,
                "allowed_now": self.allowed_now(False), "pending": pend, "job": job, "summary": self.summary,
                "inventory": ann, "diff": self.diff, "changes": histmod.describe_diff(self.diff, self._name_of), "findings": findings_now,
                "spotlight": self.devices.spotlight(ann), "run_dir": str(self.run_dir) if self.run_dir else None,
                "history": self.history[-30:], "last_zip": self.last_zip, "llm": {"state": self.llm_mgr.state, "message": self.llm_mgr.message},
                "status": self.status(), "settings": self.settings.view(), "chips": self._chips(), "starter_chips": chipsmod.STARTER, "device_types": [{"id": t, "label": devmod.TYPE_LABELS[t], "icon": devmod.ICONS[t]} for t in devmod.TYPES]}


# ---------- local HTTP API ----------

# Hard-coded so a broken Windows registry MIME type cannot make WebView2 refuse app.js (nosniff).
MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
}


class Api:
    def __init__(self, backend: Backend, token: str, ui_dir: Path):
        self.backend, self.token, self.ui_dir = backend, token, Path(ui_dir)


def make_server(backend: Backend, token: str, ui_dir: Path, port: int = 0) -> ThreadingHTTPServer:
    api = Api(backend, token, ui_dir)
    STATIC = {
        "/": "index.html",
        "/index.html": "index.html",
        "/app.js": "app.js",
        "/boot.js": "boot.js",
        "/style.css": "style.css",
    }
    CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

    class H(BaseHTTPRequestHandler):
        server_version = "HH"
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            p = self.server.server_address[1]
            return host in (f"127.0.0.1:{p}", f"localhost:{p}")

        def _send(self, code, body: bytes, ctype="application/json", extra=None):
            self._status = code
            self._ctype = ctype
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(body)
            path = (self.path or "").split("?", 1)[0]
            quiet_poll = self.command == "GET" and path == "/api/state" and code == 200
            quiet_icon = path == "/favicon.ico" and code < 400
            if not quiet_poll and not quiet_icon:
                diaglog.log("INFO" if code < 400 else "WARN", "http", method=self.command, path=path, status=code, content_type=ctype)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode("utf-8"))

        def _auth(self) -> bool:
            got = self.headers.get("X-HH-Token", "")
            if len(got) != len(api.token):
                return False
            return hmac.compare_digest(got, api.token)

        def _fail(self, code, error, event, **fields):
            diaglog.log("WARN" if code < 500 else "ERROR", event, status=code, error=error, path=(self.path or "").split("?", 1)[0], **fields)
            return self._json(code, {"error": error})

        def do_GET(self):
            self._status, self._ctype = 500, "application/json"
            try:
                if not self._host_ok():
                    return self._fail(403, "bad host", "http_bad_host")
                path = self.path.split("?", 1)[0]
                if path in STATIC:
                    name = STATIC[path]
                    f = api.ui_dir / name
                    if not f.is_file():
                        diaglog.log("ERROR", "missing_asset", path=path, file=str(f))
                        return self._json(404, {"error": "not found"})
                    data = f.read_bytes()
                    ctype = MIME_TYPES.get(f.suffix.lower(), "application/octet-stream")
                    if name == "index.html":
                        html = data.decode("utf-8")
                        html = html.replace('content=""', 'content="' + api.token + '"', 1)
                        data = html.encode("utf-8")
                    return self._send(200, data, ctype)
                if path == "/api/state":
                    if not self._auth():
                        return self._fail(401, "bad token", "http_unauthorized")
                    return self._json(200, api.backend.state())
                if path == "/favicon.ico":
                    return self._send(204, b"", "image/x-icon")
                diaglog.log("WARN", "http_404", method="GET", path=path)
                return self._json(404, {"error": "not found"})
            except Exception as e:
                diaglog.exception("http_get_crash", e, path=(self.path or "").split("?", 1)[0])
                try:
                    return self._json(500, {"error": "internal error"})
                except Exception:
                    pass

        def do_POST(self):
            self._status, self._ctype = 500, "application/json"
            try:
                if not self._host_ok():
                    return self._fail(403, "bad host", "http_bad_host")
                if not self._auth():
                    return self._fail(401, "bad token", "http_unauthorized")
                origin = self.headers.get("Origin")
                p = self.server.server_address[1]
                if origin and origin not in (f"http://127.0.0.1:{p}", f"http://localhost:{p}"):
                    return self._fail(403, "bad origin", "http_bad_origin")
                if "application/json" not in (self.headers.get("Content-Type") or ""):
                    return self._fail(415, "json only", "http_not_json")
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._fail(400, "bad length", "http_bad_length")
                if n < 0 or n > 65536:
                    self.close_connection = True
                    return self._fail(400 if n < 0 else 413, "bad length" if n < 0 else "too large", "http_bad_length", length=n)
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                    if not isinstance(body, dict):
                        raise ValueError
                except ValueError:
                    return self._fail(400, "bad json", "http_bad_json")
                b = api.backend
                path = self.path.split("?", 1)[0]
                if path == "/api/client-log":
                    event = str(body.get("event") or "ui")[:80]
                    detail = str(body.get("detail") or "")[:1500]
                    diaglog.log("INFO" if event in ("dom_ready", "handlers_bound", "state_loaded", "cards_rendered", "ui_booted") else "WARN",
                                "client_" + event, detail=detail)
                    return self._json(200, {"ok": True})
                try:
                    if path == "/api/subnet":
                        return self._json(200, b.confirm_subnet(int(body.get("index", 0)), str(body.get("typed", ""))))
                    if path == "/api/chat":
                        return self._json(200, b.chat(str(body.get("message", ""))))
                    if path == "/api/next":
                        return self._json(200, {"proposal": b.propose_next()})
                    if path == "/api/approve":
                        return self._json(200, b.approve(str(body.get("id", "")), bool(body.get("elevated", False))))
                    if path == "/api/decline":
                        b.decline(str(body.get("id", "")))
                        return self._json(200, {"ok": True})
                    if path == "/api/summarize":
                        b.summarize()
                        return self._json(200, {"ok": True})
                    if path == "/api/setup/plan":
                        return self._json(200, b.setup_plan())
                    if path == "/api/setup/accept":
                        return self._json(200, b.accept_model(str(body.get("model_id", ""))))
                    if path == "/api/gpu/scan":
                        return self._json(200, b.gpu.scan())
                    if path == "/api/gpu/close":
                        pids = body.get("pids", [])
                        if not isinstance(pids, list) or len(pids) > 50 or not all(isinstance(x, int) and not isinstance(x, bool) for x in pids):
                            raise ValueError("pids must be a short list of integers")
                        return self._json(200, {"results": b.gpu.close_selected(pids)})
                    if path == "/api/gpu/force":
                        pid = body.get("pid")
                        if not isinstance(pid, int) or isinstance(pid, bool):
                            raise ValueError("pid must be an integer")
                        return self._json(200, b.gpu.force_close(pid, body.get("confirm_unsaved") is True))
                    if path == "/api/gpu/vram":
                        return self._json(200, b.gpu.vram_now())
                    if path == "/api/settings":
                        return self._json(200, b.set_settings(body.get("patch", {})))
                    if path == "/api/device":
                        return self._json(200, b.device_update(str(body.get("key", "")), body.get("nickname"), body.get("type"), body.get("known")))
                    if path == "/api/home/save":
                        return self._json(200, b.save_home(int(body.get("index", 0)), str(body.get("typed", ""))))
                    if path == "/api/explain":
                        return self._json(200, b.explain(str(body.get("finding_id", "")), "simpler" if body.get("level") != "plain" else "plain"))
                    if path == "/api/verify":
                        return self._json(200, {"proposal": b.verify(str(body.get("finding_id", "")))})
                    if path == "/api/cancel":
                        return self._json(200, b.cancel())
                    if path == "/api/history":
                        return self._json(200, {"runs": b.history_list()})
                    if path == "/api/history/open":
                        return self._json(200, b.history_open(str(body.get("run_id", ""))))
                    if path == "/api/report":
                        return self._json(200, b.report(body.get("run_id") or None, bool(body.get("mask", False))))
                    if path == "/api/audit":
                        return self._json(200, {"entries": b.audit()})
                    if path == "/api/selfcheck":
                        return self._json(200, b.selfcheck())
                    if path == "/api/model/restart":
                        return self._json(200, b.model_restart())
                    if path == "/api/model/practice":
                        return self._json(200, b.model_practice())
                    if path == "/api/reminder/propose":
                        return self._json(200, {"proposal": b.reminder_propose(body.get("every_days"), body.get("time"))})
                    if path == "/api/reminder/remove":
                        return self._json(200, {"proposal": b.reminder_remove()})
                    if path == "/api/collect":
                        return self._json(200, {"path": b.collect(bool(body.get("redact", False)))})
                    diaglog.log("WARN", "http_404", method="POST", path=path)
                    return self._json(404, {"error": "not found"})
                except PolicyError as e:
                    diaglog.log("WARN", "policy_block", path=path, error=str(e)[:400])
                    return self._json(400, {"error": str(e), "friendly": errmod.friendly(e)})
                except (llmmod.LLMError, ValueError) as e:
                    diaglog.log("WARN", "api_error", path=path, error=str(e)[:400])
                    return self._json(400, {"error": str(e), "friendly": errmod.friendly(e)})
            except Exception as e:
                diaglog.exception("http_post_crash", e, path=(self.path or "").split("?", 1)[0])
                try:
                    return self._json(500, {"error": "internal error"})
                except Exception:
                    pass

    backend.bound_host = "127.0.0.1"
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    except OSError as e:
        diaglog.exception("http_bind_failed", e, port=port)
        raise
    diaglog.log("INFO", "http_bound", host="127.0.0.1", port=srv.server_address[1])
    return srv
