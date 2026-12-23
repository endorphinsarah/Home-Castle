"""Windows-hidden subprocess helpers.

Every child process started by Home Castle goes through this module so console
windows (PowerShell, nvidia-smi, netsh, arp, taskkill, llama-server, ...) never
flash on screen. On Windows the helpers always set CREATE_NO_WINDOW and a
STARTUPINFO that hides the window.
"""
from __future__ import annotations

import os
import subprocess

# Documented Win32 values; used when the running Python is not Windows so tests
# can still assert the helper's contract.
CREATE_NO_WINDOW = 0x08000000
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


def hidden_subprocess_kwargs(*, creationflags: int = 0, startupinfo=None) -> dict:
    """Return kwargs that keep a child process from showing a console window.

    On Windows (`os.name == "nt"`) this ALWAYS sets:
      * creationflags = CREATE_NO_WINDOW, bitwise OR'd with any caller flags
      * startupinfo.dwFlags |= STARTF_USESHOWWINDOW
      * startupinfo.wShowWindow = SW_HIDE
    On other platforms the caller flags are returned unchanged.
    """
    flags = int(creationflags or 0)
    if os.name != "nt":
        out = {}
        if flags:
            out["creationflags"] = flags
        if startupinfo is not None:
            out["startupinfo"] = startupinfo
        return out
    si = startupinfo if startupinfo is not None else _new_startupinfo()
    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", STARTF_USESHOWWINDOW)
    si.wShowWindow = getattr(subprocess, "SW_HIDE", SW_HIDE)
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW)
    return {"creationflags": flags | no_window, "startupinfo": si}


def _merge(kwargs: dict) -> dict:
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


def powershell_exe() -> str:
    """Full System32 path so a planted powershell.exe on PATH cannot run."""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def powershell_argv(command: str) -> list[str]:
    """Fixed powershell.exe argv: hidden window, no profile, non-interactive."""
    return [powershell_exe(), "-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", command]


def taskkill_exe() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "taskkill.exe")
