"""Privacy-safe diagnostic log for alpha testing.

Writes UTF-8 lines to <data>/logs/app.log and flushes immediately. Secrets, session
tokens, raw MAC addresses and raw SSIDs are masked before anything hits disk.
"""
from __future__ import annotations

import datetime as dt
import logging
import logging.handlers
import os
import re
import sys
import threading
import traceback
from pathlib import Path

_LOCK = threading.RLock()
_LOGGER: logging.Logger | None = None
_LOG_PATH: Path | None = None
_SESSION = dt.datetime.now().strftime("%Y%m%d-%H%M%S")

_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
_TOKENISH = re.compile(r"(?i)(token|api[_-]?key|authorization|bearer|x-hh-token)\s*[:=]\s*\S+")
_HASH_TOKEN = re.compile(r"[#&?]t=[A-Za-z0-9_\-]{8,}")
_SSID_FIELD = re.compile(r'(?i)("ssid"\s*:\s*")([^"]+)(")')


class _FlushFileHandler(logging.handlers.RotatingFileHandler):
    def emit(self, record):
        super().emit(record)
        try:
            self.flush()
            if self.stream:
                self.stream.flush()
                os.fsync(self.stream.fileno())
        except Exception:
            pass


def mask(text) -> str:
    """Strip secrets and mask private network identifiers."""
    s = "" if text is None else str(text)
    s = _MAC.sub(lambda m: m.group(0)[:8] + ":xx:xx:xx", s)
    s = _TOKENISH.sub(lambda m: m.group(1) + "=***", s)
    s = _HASH_TOKEN.sub("#t=***", s)
    s = _SSID_FIELD.sub(r'\1***\3', s)
    s = re.sub(r"(?i)\bSSID\s*[:=]\s*\S+", "SSID=***", s)
    return s


def log_path() -> Path | None:
    return _LOG_PATH


def session_id() -> str:
    return _SESSION


def init(data_dir: Path | str, *, also_stderr: bool = False) -> Path:
    """Create logs/app.log under the data folder. Safe to call more than once."""
    global _LOGGER, _LOG_PATH
    data_dir = Path(data_dir)
    log_dir = data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "app.log"
    with _LOCK:
        if _LOGGER is not None and _LOG_PATH == path:
            return path
        logger = logging.getLogger("homecastle.diag")
        logger.setLevel(logging.DEBUG)
        logger.handlers.clear()
        logger.propagate = False
        handler = _FlushFileHandler(path, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        if also_stderr and sys.stderr:
            sh = logging.StreamHandler(sys.stderr)
            sh.setFormatter(logging.Formatter("%(message)s"))
            logger.addHandler(sh)
        _LOGGER = logger
        _LOG_PATH = path
        session_copy = log_dir / f"app-{_SESSION}.log"
        try:
            session_copy.write_text("", encoding="utf-8")
        except OSError:
            pass
    log("INFO", "log_opened", path=str(path), session=_SESSION)
    return path


def log(level: str, event: str, **fields) -> None:
    """Write one privacy-safe line. Never raises."""
    try:
        ts = dt.datetime.now().astimezone().isoformat(timespec="milliseconds")
        bits = [ts, level.upper(), event]
        for k, v in fields.items():
            if v is None:
                continue
            bits.append(f"{k}={mask(v)}")
        line = " ".join(bits)
        with _LOCK:
            logger = _LOGGER
            path = _LOG_PATH
        if logger is None and path is None:
            return
        if logger is not None:
            logger.log(getattr(logging, level.upper(), logging.INFO), line)
        if path is not None:
            session_copy = path.parent / f"app-{_SESSION}.log"
            try:
                with open(session_copy, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError:
                pass
        elif sys.stderr:
            try:
                sys.stderr.write(line + "\n")
                sys.stderr.flush()
            except Exception:
                pass
    except Exception:
        pass


def exception(event: str, exc: BaseException | None = None, **fields) -> None:
    tb = traceback.format_exc() if exc is None or sys.exc_info()[0] else "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )
    log("ERROR", event, error=mask(exc) if exc else "", traceback=mask(tb), **fields)


def install_excepthooks() -> None:
    def _sys_hook(exc_type, exc, tb):
        log("ERROR", "uncaught_exception", error=mask(exc), traceback=mask("".join(traceback.format_exception(exc_type, exc, tb))))
        sys.__excepthook__(exc_type, exc, tb)

    def _thread_hook(args):
        log("ERROR", "uncaught_thread_exception", thread=getattr(args.thread, "name", ""),
            error=mask(args.exc_value),
            traceback=mask("".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))))

    sys.excepthook = _sys_hook
    if hasattr(threading, "excepthook"):
        threading.excepthook = _thread_hook
