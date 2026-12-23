"""Local model access. The model only ever returns text; it never runs anything.

Backends: llama.cpp llama-server (default, bundled, started and stopped by this app, 127.0.0.1 only),
Ollama (optional, must already be running on 127.0.0.1), and a Stub for tests/offline UI work.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import winproc

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
DEFAULT_INFERENCE = {"temperature": 0.0, "top_p": 1.0, "top_k": 1, "seed": 1, "ctx": 8192, "reasoning": "off"}


def pinned_inference(entry: dict | None = None, manifest: dict | None = None) -> dict:
    """Deterministic sampling settings for one curated helper."""
    base = dict(DEFAULT_INFERENCE)
    if manifest:
        base.update(manifest.get("default_inference") or {})
    if entry:
        base.update(entry.get("inference") or {})
    base["temperature"] = float(base.get("temperature", 0.0))
    base["top_p"] = float(base.get("top_p", 1.0))
    base["top_k"] = int(base.get("top_k", 1))
    base["seed"] = int(base.get("seed", 1))
    base["ctx"] = int(base.get("ctx", 8192))
    base["reasoning"] = str(base.get("reasoning") or "off")
    return base


def inference_summary(model_id: str | None, settings: dict) -> str:
    return (f"id={model_id or 'none'} temperature={settings.get('temperature')} top_p={settings.get('top_p')} "
            f"top_k={settings.get('top_k')} seed={settings.get('seed')} ctx={settings.get('ctx')} "
            f"reasoning={settings.get('reasoning')}")


class LLMError(RuntimeError):
    pass


class DownloadCancelled(LLMError):
    """The user stopped the helper download."""


def assert_loopback(url: str) -> None:
    host = urllib.parse.urlparse(url).hostname
    if host not in LOOPBACK:
        raise LLMError(f"Refusing: model endpoint host '{host}' is not loopback.")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------- parsing model output (never trusted) ----------

def parse_model_json(text: str) -> dict:
    """Extract the first JSON object from model text. Returns {} if none. Caller must still validate every field."""
    if not text:
        return {}
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    try:
        v = json.loads(t)
        return v if isinstance(v, dict) else {}
    except ValueError:
        pass
    start = t.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(t)):
            ch = t[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        v = json.loads(t[start:i + 1])
                        if isinstance(v, dict):
                            return v
                    except ValueError:
                        break
                    break
        start = t.find("{", start + 1)
    return {}


# ---------- clients ----------

class LLMClient:
    name = "base"

    def ready(self) -> tuple[bool, str]:
        return False, "not configured"

    def chat(self, messages: list[dict], json_mode: bool = False, max_tokens: int = 1500, timeout: int = 900) -> str:
        raise NotImplementedError

    def stop(self) -> None:
        pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Loopback model calls must not follow a redirect off this computer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LLMError("The helper program tried to send the request somewhere else, so it was stopped.")


_LOOPBACK_OPENER = urllib.request.build_opener(_NoRedirect)


def _urlopen_loopback(req, timeout):
    return _LOOPBACK_OPENER.open(req, timeout=timeout)


def _post_json(url: str, body: dict, headers: dict, timeout: int) -> dict:
    assert_loopback(url)
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with _urlopen_loopback(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise LLMError(f"Model server request failed: {e}") from None


def _get_json(url: str, headers: dict, timeout: int) -> dict:
    assert_loopback(url)
    req = urllib.request.Request(url, headers=headers)
    with _urlopen_loopback(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


class OpenAICompatClient(LLMClient):
    """llama-server (or any OpenAI-compatible server on loopback)."""
    name = "llama.cpp"

    def __init__(self, base_url: str, api_key: str | None = None, model: str = "local", temperature: float = 0.0,
                 inference: dict | None = None):
        assert_loopback(base_url)
        self.base = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.model = model
        self.inference = pinned_inference({"inference": inference} if inference else None)
        self.temperature = float(self.inference["temperature"] if inference else temperature)
        self.proc: LlamaServer | None = None

    def ready(self):
        try:
            req = urllib.request.Request(self.base + "/health", headers=self.headers)
            with _urlopen_loopback(req, timeout=3) as r:
                return (r.status == 200), "ok"
        except Exception as e:
            return False, str(e)[:120]

    def chat(self, messages, json_mode=False, max_tokens=1500, timeout=900):
        inf = self.inference
        body = {"model": self.model, "messages": messages, "temperature": inf["temperature"], "top_p": inf["top_p"],
                "top_k": inf["top_k"], "seed": inf["seed"], "n_ctx": inf["ctx"], "max_tokens": max_tokens, "stream": False}
        if inf.get("reasoning") == "off":
            body["reasoning_effort"] = "none"
            body["chat_template_kwargs"] = {"enable_thinking": False}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        out = _post_json(self.base + "/v1/chat/completions", body, self.headers, timeout)
        try:
            return out["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise LLMError("Unexpected reply shape from model server.") from None

    def stop(self):
        if self.proc:
            self.proc.stop()


class OllamaClient(LLMClient):
    name = "ollama"

    def __init__(self, base_url: str, model: str, temperature: float = 0.0, num_ctx: int = 8192, keep_alive: str = "5m"):
        assert_loopback(base_url)
        self.base = base_url.rstrip("/")
        self.model, self.temperature, self.num_ctx, self.keep_alive = model, temperature, num_ctx, keep_alive

    def ready(self):
        try:
            tags = _get_json(self.base + "/api/tags", {}, 3)
            have = any(m.get("name") == self.model or m.get("model") == self.model for m in tags.get("models", []))
            return (have, "ok" if have else f"model '{self.model}' not pulled (run: ollama pull {self.model})")
        except Exception as e:
            return False, str(e)[:120]

    def chat(self, messages, json_mode=False, max_tokens=1500, timeout=900):
        body = {"model": self.model, "messages": messages, "stream": False, "keep_alive": self.keep_alive,
                "options": {"temperature": 0.0, "top_p": 1.0, "top_k": 1, "seed": 1,
                            "num_ctx": self.num_ctx, "num_predict": max_tokens, "reasoning": "off"}}
        if json_mode:
            body["format"] = "json"
        out = _post_json(self.base + "/api/chat", body, {}, timeout)
        return (out.get("message") or {}).get("content", "")


class StubClient(LLMClient):
    """Deterministic fake for tests and for trying the UI without a model."""
    name = "stub"

    def __init__(self, replies=None):
        self.replies = list(replies or [])
        self.calls: list[list[dict]] = []

    def ready(self):
        return True, "stub"

    def chat(self, messages, json_mode=False, max_tokens=1500, timeout=900):
        self.calls.append(messages)
        if self.replies:
            return self.replies.pop(0)
        user = next((m.get("content") or "" for m in reversed(messages) if m.get("role") == "user"), "")
        system = next((m.get("content") or "" for m in messages if m.get("role") == "system"), "")
        allowed = []
        m = re.search(r"Actions you may suggest right now:\s*(.+)", system)
        if m:
            allowed = [a.strip() for a in m.group(1).split(",") if a.strip() and a.strip() != "none right now"]
        if allowed and re.search(r"\b(start|next|go ahead|find|scan|what now|what next)\b", user, re.I):
            return json.dumps({"reply": "Practice mode: the next step is on an Approve card. Nothing runs until you click Approve.",
                                "action": {"name": allowed[0], "args": {}}})
        return json.dumps({"reply": "Practice mode is on, so this reply is built in and nothing was downloaded. Press Next step, then Approve. I cannot run anything myself.", "action": None})


# ---------- llama-server process ----------

class _WinJob:
    """Windows job object: the OS kills the process tree if this app dies, and Cancel can end the whole tree.

    Handles are pointer-sized. ctypes defaults to 32-bit ints, which truncates handles, so every call sets argtypes.
    Return values are checked: a silent failure used to leave the kill-on-close backstop unset.
    """

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        self.k.CreateJobObjectW.restype = wintypes.HANDLE
        self.k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        self.k.SetInformationJobObject.restype = wintypes.BOOL
        self.k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self.k.AssignProcessToJobObject.restype = wintypes.BOOL
        self.k.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self.k.TerminateJobObject.restype = wintypes.BOOL
        self.h = self.k.CreateJobObjectW(None, None)
        if not self.h:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")

        class BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class IOC(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                          "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class EXT(ctypes.Structure):
            _fields_ = [("Basic", BASIC), ("Io", IOC), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
        info = EXT()
        info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.k.SetInformationJobObject(self.h, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")

    def add(self, popen) -> None:
        if not self.k.AssignProcessToJobObject(self.h, int(popen._handle)):
            import ctypes
            raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")

    def terminate(self) -> None:
        if self.h:
            self.k.TerminateJobObject(self.h, 1)


def attach_job(proc):
    """Put a Windows process in a kill-on-close job. None if that is not possible (caller falls back to taskkill /T)."""
    if sys.platform != "win32" or proc is None:
        return None
    job = _WinJob()
    job.add(proc)
    return job


class LlamaServer:
    def __init__(self, binary: str, model_path: str, port: int, api_key: str, cfg: dict):
        self.binary, self.model_path, self.port, self.api_key, self.cfg = binary, model_path, port, api_key, cfg
        self.proc: subprocess.Popen | None = None
        self._job = None
        self.log_path: Path | None = None

    def build_args(self, help_text: str = "") -> list[str]:
        c = self.cfg
        inf = pinned_inference({"inference": c.get("inference")} if c.get("inference") else None)
        ctx = c.get("ctx", inf["ctx"])
        args = [self.binary, "-m", self.model_path, "--host", "127.0.0.1", "--port", str(self.port), "--api-key", self.api_key,
                "--jinja", "-c", str(ctx), "-ngl", str(c.get("ngl", 99)),
                "--temp", str(inf["temperature"]), "--top-p", str(inf["top_p"]), "--top-k", str(inf["top_k"]),
                "--seed", str(inf["seed"])]
        if inf.get("reasoning") == "off" and (not help_text or "--reasoning-budget" in help_text):
            args += ["--reasoning-budget", "0"]
        if c.get("cpu_moe", True):
            if "--cpu-moe" in help_text or not help_text:
                args.append("--cpu-moe")
        extra = [str(x) for x in c.get("extra_args", [])]
        for tok in extra:
            low = tok.strip().lower()
            if low == "--host" or low.startswith("--host="):
                raise LLMError("The helper program must stay on this computer only.")
        args += extra
        return args

    def start(self, log_dir: Path) -> None:
        try:
            help_text = winproc.run([self.binary, "--help"], capture_output=True, text=True, timeout=30, shell=False).stdout
        except Exception:
            help_text = ""
        args = self.build_args(help_text)
        assert "127.0.0.1" == args[args.index("--host") + 1], "llama-server must bind loopback"
        log_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = log_dir / "llama-server.log"
        # Unbuffered so the log is readable while the server is still starting (a block-buffered handle stays empty).
        logf = open(self.log_path, "ab", buffering=0)
        env = dict(os.environ, DO_NOT_TRACK="1", HF_HUB_DISABLE_TELEMETRY="1")
        try:
            popen_kwargs = {"stdout": logf, "stderr": logf, "shell": False, "env": env}
            self.proc = winproc.Popen(args, **popen_kwargs)
        finally:
            logf.close()
        if sys.platform == "win32":
            try:
                self._job = attach_job(self.proc)
            except Exception:
                self._job = None
        atexit.register(self.stop)

    def wait_ready(self, client: OpenAICompatClient, timeout: int = 900) -> None:
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.proc and self.proc.poll() is not None:
                try:
                    import diaglog
                    diaglog.log("ERROR", "llama_server_crash", exit_code=self.proc.returncode)
                except Exception:
                    pass
                raise LLMError(f"llama-server exited with code {self.proc.returncode}. See {self.log_path}.")
            ok, _ = client.ready()
            if ok:
                return
            time.sleep(1.5)
        try:
            import diaglog
            diaglog.log("ERROR", "llama_server_timeout")
        except Exception:
            pass
        raise LLMError("llama-server did not become ready in time.")

    def stop(self) -> None:
        p = self.proc
        if p and p.poll() is None:
            job = self._job
            if job is not None:
                try:
                    job.terminate()
                except Exception:
                    job = None
            if job is None and sys.platform == "win32":
                winproc.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, timeout=20, shell=False)
            elif job is None:
                p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.proc = None


def find_llama_server(configured: str | None, app_dir: Path) -> str | None:
    cands = [configured] if configured else []
    exe = "llama-server.exe" if sys.platform == "win32" else "llama-server"
    cands += [str(app_dir / "llama" / exe), str(app_dir / exe)]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return shutil.which("llama-server")


def start_llamacpp(cfg_llama: dict, models_dir: Path, app_dir: Path, log_dir: Path) -> OpenAICompatClient:
    binary = find_llama_server(cfg_llama.get("binary"), app_dir)
    if not binary:
        try:
            import diaglog
            diaglog.log("ERROR", "llama_server_missing")
        except Exception:
            pass
        raise LLMError("llama-server not found. Put llama-server(.exe) in the app's 'llama' folder or set llama_cpp.binary in config.")
    model = cfg_llama.get("model_path") or str(models_dir / cfg_llama["model_file"])
    if not os.path.isfile(model):
        raise LLMError("Model file is missing.")
    port, key = free_port(), secrets.token_urlsafe(24)
    srv = LlamaServer(binary, model, port, key, cfg_llama)
    client = OpenAICompatClient(f"http://127.0.0.1:{port}", api_key=key, inference=cfg_llama.get("inference"))
    srv.start(log_dir)
    client.proc = srv
    srv.wait_ready(client)
    return client


# ---------- model download with SHA-256 ----------

def _download_cancelled(cancel) -> bool:
    return bool(cancel is not None and cancel.is_set())


def sha256_file(path: Path, progress=None, chunk: int = 8 * 2**20, cancel=None) -> str:
    h = hashlib.sha256()
    total = path.stat().st_size
    done = 0
    with open(path, "rb") as f:
        while True:
            if _download_cancelled(cancel):
                raise DownloadCancelled("The helper download was stopped.")
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
            done += len(b)
            if progress:
                progress("verifying", done, total)
    return h.hexdigest()


def verify_model(path: Path, expected_sha: str, expected_size: int | None, progress=None, cancel=None) -> bool:
    """True only if the file matches the pinned SHA-256. Caches a positive result keyed to size+mtime."""
    if not path.is_file():
        return False
    st = path.stat()
    if expected_size and st.st_size != expected_size:
        return False
    marker = path.with_suffix(path.suffix + ".verified")
    stamp = f"{expected_sha} {st.st_size} {st.st_mtime_ns}"
    if marker.is_file() and marker.read_text().strip() == stamp:
        return True
    if sha256_file(path, progress, cancel=cancel).lower() != expected_sha.lower():
        return False
    marker.write_text(stamp)
    return True


def ensure_model(model_cfg: dict, models_dir: Path, progress=None, opener=urllib.request.urlopen, free_bytes=None, cancel=None) -> Path:
    """Download (resumable) to <file>.part, verify SHA-256 against the PINNED value, then rename. Refuses unpinned downloads."""
    sha = (model_cfg.get("sha256") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise LLMError("No pinned SHA-256 for this model in config; refusing to download.")
    url = model_cfg["url"]
    if urllib.parse.urlparse(url).scheme != "https" or urllib.parse.urlparse(url).hostname not in ("huggingface.co",):
        raise LLMError("Model URL must be https://huggingface.co/...")
    models_dir.mkdir(parents=True, exist_ok=True)
    dest = models_dir / model_cfg["file"]
    size = model_cfg.get("size_bytes")
    if _download_cancelled(cancel):
        raise DownloadCancelled("The helper download was stopped.")
    if verify_model(dest, sha, size, progress, cancel=cancel):
        return dest
    part = dest.with_suffix(dest.suffix + ".part")
    have = part.stat().st_size if part.exists() else 0
    if size:
        import hardware
        free = free_bytes if free_bytes is not None else hardware.free_disk_bytes(models_dir)
        need = max(0, size - have) + 2 * 2**30
        if free is not None and free < need:
            try:
                import diaglog
                diaglog.log("ERROR", "model_download_no_disk_space", free=free, need=need)
            except Exception:
                pass
            raise LLMError("Your computer needs a bit more free storage space to download the helper.")
    req = urllib.request.Request(url, headers={"Range": f"bytes={have}-"} if have else {})
    try:
        resp = opener(req, timeout=60)
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("model_download_network", e)
        except Exception:
            pass
        raise LLMError("The helper download did not finish. You can try again.") from None
    with resp as r:
        status = getattr(r, "status", 200)
        if status >= 400:
            try:
                import diaglog
                diaglog.log("ERROR", "model_download_http", status=status)
            except Exception:
                pass
            raise LLMError("The helper download did not finish. You can try again.")
        if have and status != 206:
            have = 0
        mode = "ab" if have else "wb"
        total = (size or 0)
        with open(part, mode) as f:
            got = have
            while True:
                if _download_cancelled(cancel):
                    try:
                        import diaglog
                        diaglog.log("INFO", "model_download_cancelled")
                    except Exception:
                        pass
                    raise DownloadCancelled("The helper download was stopped.")
                b = r.read(4 * 2**20)
                if not b:
                    break
                f.write(b)
                got += len(b)
                if progress:
                    progress("downloading", got, total)
    if sha256_file(part, progress, cancel=cancel).lower() != sha:
        bad = part.with_suffix(".bad")
        part.replace(bad)
        try:
            import diaglog
            diaglog.log("ERROR", "model_download_checksum_mismatch")
        except Exception:
            pass
        raise LLMError("The helper file did not pass its safety check, so it was not used.")
    if size and part.stat().st_size != size:
        raise LLMError("Downloaded size does not match the pinned size.")
    part.replace(dest)
    verify_model(dest, sha, size, cancel=cancel)
    return dest


# ---------- manager used by the backend ----------

class LLMManager:
    """Owns the model client and its lifecycle.
    State: needs_setup | model_missing | starting | ready | error.
    The model comes from models_manifest.json; the user's accepted/overridden choice is stored in <data>/model-choice.json."""

    def __init__(self, cfg: dict, app_dir: Path, data_dir: Path, client: LLMClient | None = None, hw=None):
        self.cfg, self.app_dir, self.data_dir = cfg, Path(app_dir), Path(data_dir)
        self.client: LLMClient | None = client
        self.state = "ready" if client else "starting"
        self.message = "stub" if client else "starting"
        self._lock = threading.Lock()
        self._hw = hw                      # injectable replacement for hardware.detect
        self._plan_cache = None
        self.idle_minutes = int(cfg.get("idle_unload_minutes", 15))
        self._clock = time.monotonic
        self._last_used = self._clock()
        mp = self.app_dir / "models_manifest.json"
        self.manifest = json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {"models": [], "partial_offload_preference": []}

    @property
    def _backend(self) -> str:
        return self.cfg.get("backend", "llamacpp")

    def _models_dir(self) -> Path:
        return Path(self.cfg["llama_cpp"].get("model_dir") or (self.data_dir / "models"))

    def _choice_path(self) -> Path:
        return self.data_dir / "model-choice.json"

    def choice_id(self) -> str | None:
        try:
            return json.loads(self._choice_path().read_text(encoding="utf-8")).get("model_id")
        except (OSError, ValueError):
            return None

    def entry(self) -> dict | None:
        cid = self.choice_id()
        return next((m for m in self.manifest["models"] if m["id"] == cid), None)

    def _file_ready(self, entry: dict) -> bool:
        path = self._models_dir() / entry["file"]
        try:
            return path.is_file() and path.stat().st_size == int(entry["file_size_bytes"])
        except OSError:
            return False

    def reusable_entry(self, sel: dict | None = None) -> dict | None:
        """A model file already on disk that matches the automatic pick, or another suitable downloaded file."""
        pick_id = ((sel or {}).get("pick") or {}).get("id")
        by_id = {m["id"]: m for m in self.manifest.get("models") or []}
        if pick_id and pick_id in by_id and self._file_ready(by_id[pick_id]):
            return by_id[pick_id]
        for m in self.manifest.get("models") or []:
            if self._file_ready(m):
                return m
        return None

    def plan(self, refresh: bool = False) -> dict:
        """Hardware + recommended model + reason + alternatives, for the setup card."""
        import hardware
        import select_model
        if self._plan_cache and not refresh and time.time() - self._plan_cache[0] < 60:
            return self._plan_cache[1]
        try:
            hw = (self._hw or hardware.detect)(self._models_dir())
        except Exception as e:
            try:
                import diaglog
                diaglog.exception("hardware_detect_failed", e)
            except Exception:
                pass
            hw = {"gpus": [], "best_gpu": None, "ram": {"total_mb": None, "available_mb": None}, "free_disk_bytes": None, "cpu": {}}
        ram_total = (hw.get("ram") or {}).get("total_mb")
        sel = select_model.select(self.manifest, hw.get("best_gpu"), ram_total, hw.get("free_disk_bytes"))
        reuse = self.reusable_entry(sel)
        plain = select_model.plain_setup(sel, reuse=bool(reuse and sel.get("pick") and reuse["id"] == sel["pick"]["id"]))
        if reuse and (not sel.get("pick") or reuse["id"] != (sel.get("pick") or {}).get("id")):
            # A different already-downloaded helper is still better than asking grandma to download again.
            view = select_model._view(reuse)
            sel = dict(sel)
            sel["pick"] = view
            sel["download_label"] = view["download_label"]
            plain = select_model.plain_setup(sel, reuse=True)
        out = {"hardware": {"gpus": hw["gpus"], "best_gpu": hw.get("best_gpu"), "ram": hw["ram"],
                            "free_disk_gb": round((hw.get("free_disk_bytes") or 0) / 1e9, 1), "cpu": hw.get("cpu") or {}},
               "selection": sel, "chosen": self.choice_id(),
               "all_models": [select_model._view(m) for m in self.manifest["models"] if m.get("status") == "verified"],
               "custom_path": bool((self.cfg.get("llama_cpp") or {}).get("model_path")),
               "plain": plain, "reuse": bool(plain.get("reuse")), "reuse_id": (reuse or {}).get("id")}
        try:
            import diaglog
            dbg = sel.get("debug") or {}
            gpu = hw.get("best_gpu") or {}
            diaglog.log("INFO", "hardware_scan",
                        gpu_count=len(hw.get("gpus") or []), gpu=gpu.get("name"),
                        vram_total_mb=gpu.get("vram_total_mb"), vram_free_mb=gpu.get("vram_free_mb"),
                        ram_total_mb=ram_total, ram_available_mb=(hw.get("ram") or {}).get("available_mb"),
                        free_disk_bytes=hw.get("free_disk_bytes"),
                        cpu=(hw.get("cpu") or {}).get("name"), cpu_logical=(hw.get("cpu") or {}).get("logical_count"))
            diaglog.log("INFO", "model_plan",
                        gpu=gpu.get("name"), vram_total_mb=gpu.get("vram_total_mb"), vram_free_mb=gpu.get("vram_free_mb"),
                        ram_total_mb=ram_total, ram_available_mb=(hw.get("ram") or {}).get("available_mb"),
                        free_disk_bytes=hw.get("free_disk_bytes"), pick_id=dbg.get("pick_id") or (sel.get("pick") or {}).get("id"),
                        quant=dbg.get("quant") or (sel.get("pick") or {}).get("quant"),
                        mode=dbg.get("mode") or sel.get("mode"), extra_args=sel.get("llama_server_extra_args"),
                        skipped_disk=dbg.get("skipped_disk"), technical_reason=dbg.get("technical_reason"),
                        user_reason=sel.get("reason"), user_hint=sel.get("hint"),
                        reuse=bool(plain.get("reuse")), reuse_id=(reuse or {}).get("id"))
            if not sel.get("pick"):
                diaglog.log("ERROR", "model_plan_no_pick", reason=sel.get("reason"), mode=sel.get("mode"))
            if hw.get("free_disk_bytes") is not None and sel.get("pick"):
                need = int(sel["pick"]["size_bytes"]) + 2 * 2**30
                if hw["free_disk_bytes"] < need and not plain.get("reuse"):
                    diaglog.log("ERROR", "model_plan_no_disk_space", free=hw["free_disk_bytes"], need=need)
        except Exception:
            pass
        self._plan_cache = (time.time(), out)
        return out

    def _write_choice(self, model_id: str) -> None:
        if not any(m["id"] == model_id for m in self.manifest["models"]):
            raise LLMError("That helper is not on the list.")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._choice_path().write_text(json.dumps({"model_id": model_id}), encoding="utf-8")

    def set_choice(self, model_id: str) -> dict:
        """Accept the recommendation or override with another manifest entry. Does NOT download anything."""
        self._write_choice(model_id)
        self.client = None
        self.init()
        return {"state": self.state, "message": self.message}

    def init(self) -> None:
        """Called in a background thread at startup so the window opens immediately."""
        b = self._backend
        try:
            if b == "stub":
                self.client, self.state, self.message = StubClient(), "ready", "stub model (no real model)"
            elif b == "ollama":
                o = self.cfg["ollama"]
                c = OllamaClient(o["base_url"], o["model"], num_ctx=o.get("num_ctx", 8192))
                ok, msg = c.ready()
                if ok:
                    self.client, self.state, self.message = c, "ready", f"ollama {o['model']}"
                else:
                    self.state, self.message = "error", msg
            else:
                e = self.entry()
                if e is None:
                    try:
                        planned = self.plan()
                        reuse = self.reusable_entry(planned.get("selection"))
                        if reuse:
                            self._write_choice(reuse["id"])
                            e = reuse
                            try:
                                import diaglog
                                diaglog.log("INFO", "model_reused", model_id=reuse["id"], file=reuse["file"])
                            except Exception:
                                pass
                    except Exception as plan_ex:
                        try:
                            import diaglog
                            diaglog.exception("model_reuse_check_failed", plan_ex)
                        except Exception:
                            pass
                if e is None:
                    self.state, self.message = "needs_setup", "Download the AI helper on the setup card"
                    try:
                        planned = self.plan()
                        pick = ((planned.get("selection") or {}).get("pick") or {})
                        inf = pinned_inference(next((m for m in self.manifest["models"] if m["id"] == pick.get("id")), None), self.manifest)
                        summary = inference_summary(pick.get("id"), inf)
                        import diaglog
                        import errors as errmod
                        diaglog.log("INFO", "model_runtime", model_id=pick.get("id"), settings=summary, phase="startup")
                        errmod.set_runtime_info(summary)
                    except Exception:
                        pass
                elif not (self._models_dir() / e["file"]).is_file():
                    self.state, self.message = "model_missing", "The helper file is not downloaded yet"
                    try:
                        inf = pinned_inference(e, self.manifest)
                        summary = inference_summary(e["id"], inf)
                        import diaglog
                        import errors as errmod
                        diaglog.log("INFO", "model_runtime", model_id=e["id"], settings=summary, phase="startup")
                        errmod.set_runtime_info(summary)
                    except Exception:
                        pass
                else:
                    self.start()
        except Exception as ex:
            self.state, self.message = "error", str(ex)[:300]
            try:
                import diaglog
                diaglog.exception("llm_init_failed", ex)
            except Exception:
                pass

    def download_info(self):
        e = self.entry()
        if self._backend != "llamacpp" or self.state != "model_missing" or e is None:
            return None
        return {"file": e["file"], "size_gb": round(e["file_size_bytes"] / 1e9, 1), "host": urllib.parse.urlparse(e["url"]).hostname, "sha256": e["sha256"], "url": e["url"]}

    def download(self, progress=None, cancel=None) -> None:
        e = self.entry()
        if e is None:
            try:
                import diaglog
                diaglog.log("ERROR", "model_download_failed", detail="no model chosen")
            except Exception:
                pass
            raise LLMError("No model chosen.")
        dest = self._models_dir() / e["file"]
        if dest.is_file() and verify_model(dest, e["sha256"], e["file_size_bytes"], progress, cancel=cancel):
            try:
                import diaglog
                diaglog.log("INFO", "model_download_skipped_reuse", model_id=e["id"], file=e["file"])
            except Exception:
                pass
            return
        try:
            ensure_model({"url": e["url"], "file": e["file"], "sha256": e["sha256"], "size_bytes": e["file_size_bytes"]}, self._models_dir(), progress, cancel=cancel)
        except Exception as ex:
            try:
                import diaglog
                msg = str(ex).lower()
                if "safety check" in msg or "sha-256" in msg:
                    diaglog.log("ERROR", "model_download_hash_mismatch", model_id=e["id"])
                elif "storage" in msg:
                    diaglog.log("ERROR", "model_download_no_disk_space", model_id=e["id"])
                elif "cancel" in msg:
                    diaglog.log("ERROR", "model_download_cancelled", model_id=e["id"])
                else:
                    diaglog.exception("model_download_failed", ex, model_id=e["id"])
            except Exception:
                pass
            raise

    def start(self) -> None:
        with self._lock:
            e = self.entry()
            self.state, self.message = "starting", "loading the model (first load can take a few minutes)"
            path = self._models_dir() / e["file"]
            if not verify_model(path, e["sha256"], e["file_size_bytes"]):
                self.state, self.message = "error", "model file failed SHA-256 verification; delete it and download again"
                return
            m = dict(self.cfg["llama_cpp"])
            inf = pinned_inference(e, self.manifest)
            m["inference"] = inf
            m["ctx"] = inf["ctx"]
            if m.get("cpu_moe", "auto") == "auto":
                try:
                    m["cpu_moe"] = self.plan()["selection"]["mode"] != "full_gpu"
                except Exception:
                    m["cpu_moe"] = True
            summary = inference_summary(e["id"], inf)
            try:
                import diaglog
                import errors as errmod
                diaglog.log("INFO", "model_runtime", model_id=e["id"], settings=summary, phase="startup")
                errmod.set_runtime_info(summary)
            except Exception:
                pass
            try:
                self.client = start_llamacpp({**m, "model_path": str(path)}, self._models_dir(), self.app_dir, self.data_dir / "logs")
                self.state, self.message = "ready", f"llama.cpp {e['file']}"
            except Exception as ex:
                self.state, self.message = "error", str(ex)[:300]
                try:
                    import diaglog
                    diaglog.exception("llama_server_start_failed", ex)
                except Exception:
                    pass
                return
        if self.cfg.get("smoke_test", True):
            self.smoke_test()

    def smoke_test(self) -> bool:
        """One tiny local request after (re)start. Reports only; never changes state to error."""
        if self.client is None:
            return False
        try:
            out = self.client.chat([{"role": "user", "content": "Reply with exactly the word OK."}], json_mode=False, max_tokens=16, timeout=300)
            ok = bool(out and out.strip())
            self.message += " - smoke test passed" if ok else " - smoke test: empty reply"
            return ok
        except Exception as ex:
            self.message += f" - smoke test FAILED: {str(ex)[:120]}"
            return False

    # ----- idle unload / wake / restart -----
    def touch(self) -> None:
        self._last_used = self._clock()

    def maybe_unload(self, busy: bool = False) -> bool:
        """Free the GPU/RAM after idle_minutes without use (0 = never). Only for the llama-server we started ourselves."""
        c = self.client
        if busy or self.state != "ready" or self.idle_minutes <= 0 or self._backend != "llamacpp" or c is None or getattr(c, "proc", None) is None:
            return False
        if self._clock() - self._last_used < self.idle_minutes * 60:
            return False
        if not self._lock.acquire(blocking=False):
            return False
        try:
            self.client = None
            self.state, self.message = "unloaded", f"unloaded after {self.idle_minutes} idle minutes to free memory; it wakes when you chat"
        finally:
            self._lock.release()
        try:
            c.stop()
        except Exception:
            pass
        return True

    def ensure_loaded(self) -> None:
        if self.state == "unloaded":
            self.state, self.message = "starting", "waking the model"
            self.touch()
            threading.Thread(target=self.init, daemon=True).start()

    def use_practice(self) -> dict:
        """Switch to the built-in stub. No download, no GPU. Used so the whole flow can be tried with no model file."""
        with self._lock:
            old, self.client = self.client, None
            self.cfg["backend"] = "stub"
            self.client = StubClient()
            self.state = "ready"
            self.message = "practice mode (no real model, nothing downloaded)"
            self._last_used = self._clock()
        if old is not None:
            try:
                old.stop()
            except Exception:
                pass
        return {"state": self.state, "message": self.message}

    def restart(self) -> None:
        """Stop the model server (if we own one) and load it again."""
        c, self.client = self.client, None
        if c is not None:
            try:
                c.stop()
            except Exception:
                pass
        self._plan_cache = None
        self.state, self.message = "starting", "restarting the model"
        self.touch()
        threading.Thread(target=self.init, daemon=True).start()

    def describe(self) -> dict:
        return {"backend": self._backend, "state": self.state, "message": self.message, "model_id": self.choice_id()}

    def stop(self) -> None:
        c = self.client
        if c is not None and hasattr(c, "stop"):
            c.stop()
