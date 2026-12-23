"""Read and write host check targets. Catalog rows are the only allowed targets.

Tests use MemoryStore. On Windows, RegistryStore talks to the live registry.
Unknown reads are never treated as a pass.
"""
from __future__ import annotations

import sys
from typing import Any


def empty_state(*, known: bool = False, exists: bool = False, value: Any = None, value_type: str | None = None) -> dict:
    return {"known": bool(known), "exists": bool(exists), "value": value, "type": value_type}


class MemoryStore:
    """In-memory stand-in used by tests and by non-Windows audit runs."""

    def __init__(self, values: dict | None = None, *, os_name: str = "Windows", edition: str = "Home", build: int = 22631):
        self.values = dict(values or {})
        self.os_name = os_name
        self.edition = edition
        self.build = build
        self.writes: list[tuple] = []

    def machine(self) -> dict:
        return {"os": self.os_name, "edition": self.edition, "build": self.build}

    def read(self, check: dict) -> dict:
        if check["kind"] != "registry":
            return empty_state(known=True, exists=False)
        key = (check["hive"], check["path"], check["name"])
        if key not in self.values:
            return empty_state(known=True, exists=False)
        value, value_type = self.values[key]
        return empty_state(known=True, exists=True, value=value, value_type=value_type)

    def write(self, check: dict, value, value_type: str | None = None) -> None:
        if check["kind"] != "registry" or check.get("read_only"):
            raise ValueError("This check cannot change the computer.")
        key = (check["hive"], check["path"], check["name"])
        self.values[key] = (value, value_type or check.get("value_type"))
        self.writes.append(("set", key, value))

    def delete(self, check: dict) -> None:
        if check["kind"] != "registry" or check.get("read_only"):
            raise ValueError("This check cannot change the computer.")
        key = (check["hive"], check["path"], check["name"])
        self.values.pop(key, None)
        self.writes.append(("delete", key, None))


class RegistryStore:
    """Live Windows registry access. Paths come only from the verified catalog."""

    def __init__(self):
        if sys.platform != "win32":
            raise OSError("Registry access is only available on Windows.")
        import winreg  # noqa: F401  (imported only on Windows)
        self._winreg = __import__("winreg")

    def machine(self) -> dict:
        edition = "Home"
        build = 0
        try:
            key = self._winreg.OpenKey(self._winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            try:
                edition_id, _ = self._winreg.QueryValueEx(key, "EditionID")
                build_s, _ = self._winreg.QueryValueEx(key, "CurrentBuild")
            finally:
                self._winreg.CloseKey(key)
            edition = "Home" if str(edition_id).lower().startswith(("core", "home")) else "Pro"
            build = int(str(build_s))
        except OSError:
            pass
        return {"os": "Windows", "edition": edition, "build": build}

    def _hive(self, name: str):
        return self._winreg.HKEY_LOCAL_MACHINE if name == "HKLM" else self._winreg.HKEY_CURRENT_USER

    def read(self, check: dict) -> dict:
        if check["kind"] != "registry":
            return empty_state(known=True, exists=False)
        try:
            key = self._winreg.OpenKey(self._hive(check["hive"]), check["path"])
        except FileNotFoundError:
            return empty_state(known=True, exists=False)
        except OSError:
            return empty_state(known=False)
        try:
            value, typ = self._winreg.QueryValueEx(key, check["name"])
        except FileNotFoundError:
            return empty_state(known=True, exists=False)
        except OSError:
            return empty_state(known=False)
        finally:
            self._winreg.CloseKey(key)
        value_type = "dword" if typ == self._winreg.REG_DWORD else "string"
        return empty_state(known=True, exists=True, value=value, value_type=value_type)

    def write(self, check: dict, value, value_type: str | None = None) -> None:
        if check["kind"] != "registry" or check.get("read_only"):
            raise ValueError("This check cannot change the computer.")
        hive = self._hive(check["hive"])
        key = self._winreg.CreateKeyEx(hive, check["path"], 0, self._winreg.KEY_SET_VALUE)
        try:
            kind = value_type or check.get("value_type")
            if kind == "dword":
                self._winreg.SetValueEx(key, check["name"], 0, self._winreg.REG_DWORD, int(value))
            else:
                self._winreg.SetValueEx(key, check["name"], 0, self._winreg.REG_SZ, str(value))
        finally:
            self._winreg.CloseKey(key)

    def delete(self, check: dict) -> None:
        if check["kind"] != "registry" or check.get("read_only"):
            raise ValueError("This check cannot change the computer.")
        try:
            key = self._winreg.OpenKey(self._hive(check["hive"]), check["path"], 0, self._winreg.KEY_SET_VALUE)
        except FileNotFoundError:
            return
        try:
            self._winreg.DeleteValue(key, check["name"])
        except FileNotFoundError:
            return
        finally:
            self._winreg.CloseKey(key)


def default_store():
    if sys.platform == "win32":
        try:
            return RegistryStore()
        except OSError:
            return MemoryStore(os_name="Windows")
    return MemoryStore(os_name="Linux", edition="Home", build=0)
