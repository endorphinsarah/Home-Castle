"""User preferences saved as JSON in the data folder (not browser storage: the embedded window may not keep localStorage)."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

DEFAULTS = {"theme": "dark", "text_scale": 1.0, "plain_language": True, "first_run_ack": False, "idle_unload_minutes": 15,
            "reminder": {"enabled": False, "every_days": 30, "time": "19:00"}}


class SettingsError(ValueError):
    pass


def _validate(key, v):
    if key == "theme":
        if v not in ("dark", "light"):
            raise SettingsError("theme must be dark or light")
        return v
    if key == "text_scale":
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not (0.8 <= float(v) <= 1.6):
            raise SettingsError("text_scale must be between 0.8 and 1.6")
        return round(float(v), 2)
    if key in ("plain_language", "first_run_ack"):
        if not isinstance(v, bool):
            raise SettingsError(f"{key} must be true or false")
        return v
    if key == "idle_unload_minutes":
        if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 240):
            raise SettingsError("idle_unload_minutes must be 0 (never) to 240")
        return v
    raise SettingsError(f"unknown or read-only setting '{key}'")


class Settings:
    def __init__(self, path: Path, defaults: dict | None = None):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.data = json.loads(json.dumps(DEFAULTS))
        for k, v in (defaults or {}).items():
            if k in self.data and k != "reminder":
                self.data[k] = v
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            for k, v in saved.items():
                if k == "reminder" and isinstance(v, dict):
                    self.data["reminder"].update({kk: vv for kk, vv in v.items() if kk in self.data["reminder"]})
                elif k in self.data:
                    try:
                        self.data[k] = _validate(k, v)
                    except SettingsError:
                        pass
        except OSError:
            pass
        except ValueError as e:
            try:
                import diaglog
                diaglog.log("WARN", "corrupt_settings_recovered", path=str(self.path), error=str(e)[:200])
            except Exception:
                pass

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def update(self, patch: dict) -> dict:
        if not isinstance(patch, dict) or not patch:
            raise SettingsError("nothing to change")
        clean = {k: _validate(k, v) for k, v in patch.items()}
        with self._lock:
            self.data.update(clean)
            self._save()
            return json.loads(json.dumps(self.data))

    def set_reminder(self, **kw) -> dict:
        """Only the app calls this, after the schtasks approval card ran."""
        with self._lock:
            self.data["reminder"].update(kw)
            self._save()
            return dict(self.data["reminder"])

    def view(self) -> dict:
        with self._lock:
            return json.loads(json.dumps(self.data))
