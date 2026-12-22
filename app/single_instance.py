"""Only one copy of the app at a time (two copies would fight over the model port and the run folder).
An OS file lock on <data>/app.lock, released automatically if the process dies."""
from __future__ import annotations

import os
import sys
from pathlib import Path


class InstanceLock:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._fh = None

    def holder_pid(self) -> int | None:
        try:
            raw = self.path.read_text(encoding="ascii", errors="ignore").strip().strip("\0")
            return int(raw) if raw.isdigit() else None
        except OSError:
            return None

    def holder_alive(self) -> bool:
        pid = self.holder_pid()
        if not pid:
            return False
        try:
            if sys.platform == "win32":
                import ctypes
                handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
                if handle:
                    ctypes.windll.kernel32.CloseHandle(handle)
                    return True
                return False
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Binary, not append: on Windows "a+" writes ignore the seek and land at the end.
        # A zero-length file cannot be locked with msvcrt, so seed one byte first.
        if not self.path.exists() or self.path.stat().st_size < 1:
            self.path.write_bytes(b"\0")
        fh = open(self.path, "r+b")
        try:
            if sys.platform == "win32":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        pid = str(os.getpid()).encode("ascii")
        fh.seek(0)
        fh.write(pid)
        fh.truncate()
        fh.flush()
        self._fh = fh
        return True

    def release(self) -> None:
        if self._fh:
            try:
                if sys.platform == "win32":
                    import msvcrt
                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._fh.close()
                self._fh = None
