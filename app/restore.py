"""System restore point helper. Skip a duplicate from the last 24 hours. Fail closed."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import winproc
from errors import PolicyError

DAY_S = 24 * 60 * 60
LIST_SCRIPT = (
    "$ErrorActionPreference='Stop'; "
    "$pts = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue); "
    "$out = @(); "
    "foreach ($p in $pts) { "
    "  $t = [Management.ManagementDateTimeConverter]::ToDateTime($p.CreationTime); "
    "  $out += [pscustomobject]@{ time = $t.ToUniversalTime().ToString('o'); desc = [string]$p.Description } "
    "}; "
    "$out | ConvertTo-Json -Compress"
)
CREATE_SCRIPT = (
    "$ErrorActionPreference='Stop'; "
    "Checkpoint-Computer -Description 'Home Castle restore point' -RestorePointType MODIFY_SETTINGS"
)


class RestoreError(PolicyError):
    """A required restore point could not be created."""


class RestoreGuard:
    def __init__(self, data_dir: Path, clock, runner=None, lister=None, creator=None):
        self.data_dir = Path(data_dir)
        self.stamp_path = self.data_dir / "restore-point.json"
        self.clock = clock
        self.runner = runner
        self.lister = lister
        self.creator = creator

    def _stamp(self) -> dict:
        if not self.stamp_path.is_file():
            return {}
        try:
            data = json.loads(self.stamp_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_stamp(self, created: float, skipped: bool) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.stamp_path.write_text(json.dumps({"created": created, "skipped": skipped}), encoding="utf-8")

    def recent_local(self) -> bool:
        stamp = self._stamp()
        created = stamp.get("created")
        if created is None:
            return False
        try:
            return (float(self.clock()) - float(created)) < DAY_S
        except (TypeError, ValueError):
            return False

    def list_windows_points(self) -> list[dict]:
        if self.lister:
            return list(self.lister() or [])
        if sys.platform != "win32":
            return []
        argv = winproc.powershell_argv(LIST_SCRIPT)
        run = self.runner or winproc.run
        try:
            proc = run(argv, capture_output=True, text=True, timeout=90, shell=False)
        except Exception as e:
            raise RestoreError("Home Castle could not check recent restore points, so it will not change settings.") from e
        if proc.returncode:
            raise RestoreError("Home Castle could not check recent restore points, so it will not change settings.")
        text = (proc.stdout or "").strip() or "[]"
        try:
            data = json.loads(text)
        except ValueError:
            return []
        if isinstance(data, dict):
            data = [data]
        return list(data or [])

    def windows_recent(self) -> bool:
        now = float(self.clock())
        for row in self.list_windows_points():
            raw = row.get("created") or row.get("time")
            if raw is None:
                continue
            try:
                if isinstance(raw, (int, float)):
                    ts = float(raw)
                else:
                    import datetime as dt
                    ts = dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
            except (TypeError, ValueError):
                continue
            if 0 <= (now - ts) < DAY_S:
                return True
        return False

    def ensure(self, *, required: bool = True) -> dict:
        if self.recent_local() or (sys.platform == "win32" and self.windows_recent()) or (
            self.lister is not None and self.windows_recent()
        ):
            self._write_stamp(float(self._stamp().get("created") or self.clock()), skipped=True)
            return {"ok": True, "created": False, "skipped": True, "plain": "A restore point from the last day is already there."}
        try:
            if self.creator:
                ok = bool(self.creator())
            elif sys.platform != "win32":
                ok = True
            else:
                argv = winproc.powershell_argv(CREATE_SCRIPT)
                run = self.runner or winproc.run
                proc = run(argv, capture_output=True, text=True, timeout=90, shell=False)
                ok = proc.returncode == 0
        except RestoreError:
            raise
        except Exception as e:
            if required:
                raise RestoreError("Home Castle could not make a restore point, so it will not change settings.") from e
            return {"ok": False, "created": False, "skipped": False, "plain": "A restore point could not be made."}
        if not ok:
            if required:
                raise RestoreError("Home Castle could not make a restore point, so it will not change settings.")
            return {"ok": False, "created": False, "skipped": False, "plain": "A restore point could not be made."}
        self._write_stamp(float(self.clock()), skipped=False)
        return {"ok": True, "created": True, "skipped": False, "plain": "A restore point was made before any change."}
