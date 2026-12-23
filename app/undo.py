"""Append-only undo journal with first-touch originals and conflict-aware restore.

A change is aborted if the Prepared journal write fails. originally_absent is
recorded only on the first touch of a target. Undo walks reverse order, refuses
to overwrite a setting that changed after Home Castle touched it, and validates
every target against the verified catalog.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from catalog import catalog_targets, target_key
from errors import PolicyError


class JournalError(PolicyError):
    """The undo journal could not be written, so the change was not made."""


def _states_equal(a: dict | None, b: dict | None) -> bool:
    if not a or not b:
        return False
    return (
        bool(a.get("known")) == bool(b.get("known"))
        and bool(a.get("exists")) == bool(b.get("exists"))
        and a.get("value") == b.get("value")
        and (a.get("type") or None) == (b.get("type") or None)
    )


class UndoJournal:
    def __init__(self, data_dir: Path, catalog: dict, store, clock=None):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "undo-journal.jsonl"
        self.originals_path = self.data_dir / "undo-originals.json"
        self.lock_path = self.data_dir / "mutation.lock"
        self.catalog = catalog
        self.store = store
        self.clock = clock
        self.allowed = catalog_targets(catalog)

    def _now(self) -> str:
        if self.clock:
            return str(self.clock())
        import datetime as dt
        return dt.datetime.now().astimezone().isoformat()

    def _append(self, row: dict) -> None:
        line = json.dumps(row, ensure_ascii=True) + "\n"
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            raise JournalError("Home Castle could not save the undo note, so it did not change this setting.") from e

    def load_entries(self) -> list[dict]:
        if not self.path.is_file():
            return []
        rows = []
        try:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rows.append(json.loads(line))
        except (OSError, ValueError) as e:
            raise JournalError("The undo notes could not be read.") from e
        return rows

    def load_originals(self) -> dict:
        if not self.originals_path.is_file():
            return {}
        try:
            data = json.loads(self.originals_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save_originals(self, originals: dict) -> None:
        tmp = self.originals_path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(originals, indent=2), encoding="utf-8")
            tmp.replace(self.originals_path)
        except OSError as e:
            raise JournalError("Home Castle could not save the original setting, so it did not change anything.") from e

    def remember_original(self, check: dict, before: dict) -> dict:
        """First-write-wins. A second apply must not overwrite the true original."""
        key = target_key(check)
        originals = self.load_originals()
        if key in originals:
            return originals[key]
        record = {
            "check_id": check["id"],
            "target": key,
            "known": bool(before.get("known")),
            "exists": bool(before.get("exists")),
            "value": before.get("value"),
            "type": before.get("type"),
            "originally_absent": (not bool(before.get("exists"))) if before.get("known") else False,
        }
        originals[key] = record
        self._save_originals(originals)
        return record

    def acquire(self) -> None:
        if self.lock_path.exists():
            raise PolicyError("Another change is already running. Wait for it to finish.")
        try:
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, b"1")
            os.close(fd)
        except FileExistsError as e:
            raise PolicyError("Another change is already running. Wait for it to finish.") from e
        except OSError as e:
            raise PolicyError("Home Castle could not start a safe change.") from e

    def release(self) -> None:
        try:
            self.lock_path.unlink(missing_ok=True)
        except OSError:
            pass

    def prepare(self, check: dict, before: dict, preview_before: dict | None = None) -> dict:
        if check.get("read_only") or not check.get("reversible"):
            raise PolicyError("That item can only be looked at, not changed.")
        key = target_key(check)
        if key not in self.allowed:
            raise PolicyError("That setting is not on the trusted check list.")
        if preview_before is not None and not _states_equal(before, preview_before):
            raise PolicyError("This setting changed since the preview, so Home Castle did not touch it.")
        original = self.remember_original(check, before)
        seq = len(self.load_entries()) + 1
        row = {
            "seq": seq,
            "status": "Prepared",
            "check_id": check["id"],
            "target": key,
            "before": {
                "known": bool(before.get("known")),
                "exists": bool(before.get("exists")),
                "value": before.get("value"),
                "type": before.get("type"),
                "originally_absent": bool(original.get("originally_absent")),
            },
            "time": self._now(),
        }
        self._append(row)
        return row

    def finish(self, prepared: dict, after: dict, status: str) -> dict:
        row = {
            "seq": prepared["seq"],
            "status": status,
            "check_id": prepared["check_id"],
            "target": prepared["target"],
            "before": prepared["before"],
            "after": {
                "known": bool(after.get("known")),
                "exists": bool(after.get("exists")),
                "value": after.get("value"),
                "type": after.get("type"),
            },
            "time": self._now(),
        }
        self._append(row)
        return row

    def _latest_applied(self) -> list[dict]:
        latest: dict[int, dict] = {}
        for row in self.load_entries():
            latest[int(row["seq"])] = row
        applied = [r for r in latest.values() if r.get("status") in ("Verified", "Applied", "PendingReboot")]
        applied.sort(key=lambda r: int(r["seq"]), reverse=True)
        return applied

    def undo(self, checks_by_id: dict) -> list[dict]:
        results = []
        for row in self._latest_applied():
            check = checks_by_id.get(row["check_id"])
            if check is None or target_key(check) != row.get("target") or row.get("target") not in self.allowed:
                results.append({"seq": row["seq"], "check_id": row.get("check_id"), "status": "rejected",
                                "plain": "This undo note is not on the trusted check list, so it was left alone."})
                continue
            current = self.store.read(check)
            after = row.get("after") or {}
            before = row.get("before") or {}
            originals = self.load_originals()
            original = originals.get(row["target"]) or before
            if _states_equal(current, original) or (original.get("originally_absent") and current.get("known") and not current.get("exists")):
                results.append({"seq": row["seq"], "check_id": check["id"], "status": "already_restored",
                                "plain": "This setting is already back to how it was."})
                continue
            if after and not _states_equal(current, after):
                results.append({"seq": row["seq"], "check_id": check["id"], "status": "conflict",
                                "plain": "This setting was changed after Home Castle touched it, so Undo left it alone."})
                continue
            if original.get("originally_absent") or not original.get("exists"):
                self.store.delete(check)
            else:
                self.store.write(check, original.get("value"), original.get("type") or check.get("value_type"))
            restored = self.store.read(check)
            self._append({
                "seq": row["seq"],
                "status": "Restored",
                "check_id": check["id"],
                "target": row["target"],
                "before": before,
                "after": restored,
                "time": self._now(),
            })
            results.append({"seq": row["seq"], "check_id": check["id"], "status": "restored",
                            "plain": "This setting was put back."})
        return results
