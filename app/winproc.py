"""Windows-hidden subprocess helpers.

Every child process started by Home Castle goes through this module so console
windows (PowerShell, nvidia-smi, netsh, arp, taskkill, llama-server, ...) never
flash on screen. On Windows the helpers always set CREATE_NO_WINDOW and a
STARTUPINFO that hides the window.
"""
from __future__ import annotations

import copy
import os
import subprocess
import sys

# Documented Win32 values; used when the running Python is not Windows so tests
# can still assert the helper's contract.
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_CONSOLE = 0x00000010
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0
CREATE_NEW_PROCESS_GROUP = 0x00000200


class _StartupInfo:
    """Minimal STARTUPINFO stand-in for non-Windows unit tests."""

    def __init__(self):
        self.dwFlags = 0
        self.wShowWindow = 1  # SW_SHOWNORMAL


def _new_startupinfo():
    factory = getattr(subprocess, "STARTUPINFO", None)
    if factory is not None:
        return factory()
    return _StartupInfo()


def _copy_startupinfo(startupinfo):
    """Copy a caller STARTUPINFO so hiding the window cannot mutate shared state."""
    if startupinfo is None:
        return _new_startupinfo()
    try:
        copied = copy.copy(startupinfo)
        if copied is not startupinfo:
            return copied
    except Exception:
        pass
    si = _new_startupinfo()
    for attr in ("dwFlags", "wShowWindow", "hStdInput", "hStdOutput", "hStdError"):
        if hasattr(startupinfo, attr):
            try:
                setattr(si, attr, getattr(startupinfo, attr))
            except Exception:
                pass
    return si


def hidden_subprocess_kwargs(*, creationflags: int = 0, startupinfo=None) -> dict:
    """Return kwargs that keep a child process from showing a console window.

    On Windows (`os.name == "nt"`) this ALWAYS sets:
      * creationflags = CREATE_NO_WINDOW, bitwise OR'd with any caller flags
      * startupinfo.dwFlags |= STARTF_USESHOWWINDOW
      * startupinfo.wShowWindow = SW_HIDE
    On other platforms the caller flags are returned unchanged.
    """
    flags = int(creationflags or 0) & ~CREATE_NEW_CONSOLE
    if os.name != "nt":
        out = {}
        if flags:
            out["creationflags"] = flags
        if startupinfo is not None:
            out["startupinfo"] = startupinfo
        return out
    si = _copy_startupinfo(startupinfo)
    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", STARTF_USESHOWWINDOW)
    si.wShowWindow = getattr(subprocess, "SW_HIDE", SW_HIDE)
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW)
    return {"creationflags": flags | no_window, "startupinfo": si}


def _merge(kwargs: dict) -> dict:
    kwargs["shell"] = False
    extra_flags = kwargs.pop("creationflags", 0) or 0
    si = kwargs.pop("startupinfo", None)
    kwargs.update(hidden_subprocess_kwargs(creationflags=extra_flags, startupinfo=si))
    return kwargs


def run(*popenargs, **kwargs):
    return subprocess.run(*popenargs, **_merge(kwargs))


def Popen(*popenargs, **kwargs):
    return subprocess.Popen(*popenargs, **_merge(kwargs))


def check_output(*popenargs, **kwargs):
    return subprocess.check_output(*popenargs, **_merge(kwargs))


def call(*popenargs, **kwargs):
    return subprocess.call(*popenargs, **_merge(kwargs))


def _windows_root() -> str:
    """Windows folder from the OS, not from process environment variables."""
    if sys.platform == "win32":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(260)
            n = int(ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 260) or 0)
            root = (buf.value or "").strip()
            if n and root and os.path.isdir(root):
                return root
        except Exception:
            pass
        return r"C:\Windows"
    return r"C:\Windows"


def _system32_exe(*parts: str) -> str:
    root = os.path.normpath(_windows_root())
    path = os.path.normpath(os.path.join(root, "System32", *parts))
    root_prefix = root.rstrip("\\/") + os.sep
    alt_prefix = root.rstrip("\\/") + "\\"
    if not (path.lower().startswith(root_prefix.lower()) or path.lower().startswith(alt_prefix.lower()) or path.lower().startswith(root.lower() + "/")):
        raise OSError("Refusing a helper path outside the Windows folder.")
    # Only require the file when this really is a Windows install tree. Tests
    # may mock sys.platform on Linux, where C:\Windows is not present.
    if os.path.isdir(root) and not os.path.isfile(path):
        raise FileNotFoundError(path)
    return path


def powershell_exe() -> str:
    """Full System32 path so a planted powershell.exe on PATH cannot run."""
    return _system32_exe("WindowsPowerShell", "v1.0", "powershell.exe")


def powershell_argv(command: str) -> list[str]:
    """Fixed powershell.exe argv: hidden window, no profile, non-interactive.

    Callers must pass a fixed internal script. User text is never interpolated.
    """
    if not isinstance(command, str) or not command.strip() or "\x00" in command:
        raise ValueError("PowerShell command must be a fixed internal script.")
    return [powershell_exe(), "-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", command]


def taskkill_exe() -> str:
    return _system32_exe("taskkill.exe")
