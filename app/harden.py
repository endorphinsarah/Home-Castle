"""Audit -> plan/preview -> gated apply for the deterministic check catalog.

The app stays audit-first. Apply verifies the catalog manifest, creates a restore
point, writes the undo journal, then changes only approved reversible settings.
"""
from __future__ import annotations

import json
from pathlib import Path

import baseline as basemod
import catalog as catmod
import scoring as scoremod
from catalog import CatalogError, applicable, target_key
from errors import PolicyError
from restore import RestoreError, RestoreGuard
from undo import JournalError, UndoJournal


def _cmp(operator: str, current, expected) -> bool:
    if operator == "eq":
        return current == expected
    if operator == "gte":
        try:
            return current >= expected
        except TypeError:
            return False
    if operator == "lte":
        try:
            return current <= expected
        except TypeError:
            return False
    return False


def _lan_open_ports(inventory: dict | None) -> dict[int, list[str]]:
    found: dict[int, list[str]] = {}
    for d in (inventory or {}).get("devices") or []:
        for p in d.get("open_ports") or []:
            try:
                port = int(p.get("port"))
            except (TypeError, ValueError):
                continue
            found.setdefault(port, []).append(d.get("ip") or "")
    return found


def evaluate_check(check: dict, store, inventory: dict | None, machine: dict) -> dict:
    row = {
        "id": check["id"],
        "title": check["title"],
        "stage": check["stage"],
        "severity": check["severity"],
        "reversible": check["reversible"],
        "restart_required": check["restart_required"],
        "impact": check["impact"],
        "breakage_risk": check["breakage_risk"],
        "source_url": check["source_url"],
        "read_only": check["read_only"],
        "exposure": check.get("exposure") or "host",
        "expected": check["expected"],
        "applicable": applicable(check, machine),
        "status": "skipped",
        "current": None,
        "plain": check["title"],
    }
    if not row["applicable"]:
        row["plain"] = check["title"] + " does not apply to this computer."
        return row
    if check["kind"] == "lan_port":
        if not inventory or not inventory.get("port_data_present"):
            row["status"] = "unknown"
            row["plain"] = "Door checks have not run yet, so this item is waiting."
            return row
        opens = _lan_open_ports(inventory).get(int(check["port"])) or []
        row["current"] = "open" if opens else "closed"
        row["status"] = "fail" if opens else "pass"
        row["devices"] = opens
        row["plain"] = check["title"] if not opens else (check["title"] + ". A device still answers on that door.")
        return row
    state = store.read(check)
    row["current_state"] = state
    if not state.get("known"):
        row["status"] = "unknown"
        row["plain"] = "Home Castle could not read this setting, so it is not counted as safe."
        return row
    current = state.get("value") if state.get("exists") else None
    row["current"] = current
    if not state.get("exists"):
        # Absent: compare against default when the expected value is the Windows default.
        ok = check["expected"] == check.get("default")
        row["status"] = "pass" if ok else "fail"
    else:
        row["status"] = "pass" if _cmp(check["operator"], current, check["expected"]) else "fail"
    row["plain"] = check["title"] if row["status"] == "pass" else (check["impact"])
    return row


def audit(catalog: dict, store, inventory: dict | None = None) -> dict:
    machine = store.machine() if hasattr(store, "machine") else {}
    results = [evaluate_check(c, store, inventory, machine) for c in catalog["checks"]]
    scored = scoremod.posture_score(results)
    fails = [r for r in results if r["status"] == "fail"]
    ranked = scoremod.rank_findings(fails, {"listening": bool(inventory and inventory.get("port_data_present"))})
    alerts = []
    for row in ranked:
        signals = [{"score": 80 if row["severity"] == "high" else 55 if row["severity"] == "medium" else 30,
                    "reason": row["title"], "evidence": {"id": row["id"], "current": row.get("current")}}]
        if row.get("exposure") == "lan":
            signals.append({"score": 40, "reason": "This is reachable on your home network.", "evidence": {"exposure": "lan"}})
        alerts.append({**row, "alert": scoremod.score_finding(signals)})
    return {
        "machine": machine,
        "results": results,
        "posture": scored,
        "ranked": alerts,
        "fail_count": len(fails),
    }


def plan(audit_result: dict, catalog: dict) -> dict:
    items = []
    for row in audit_result.get("results") or []:
        if row.get("status") != "fail" or row.get("read_only") or not row.get("reversible"):
            continue
        check = catalog["by_id"][row["id"]]
        risk = {"low": "This change is unlikely to cause trouble.",
                "medium": "This change might affect an older device or feature.",
                "high": "This change could interrupt something you use."}.get(
                    check["breakage_risk"], "Please review this change before approving.")
        items.append({
            "id": check["id"],
            "title": check["title"],
            "current": row.get("current"),
            "proposed": check["expected"],
            "breakage_risk": check["breakage_risk"],
            "restart_required": check["restart_required"],
            "impact": check["impact"],
            "plain": (
                f"{check['title']}: not yet in the safer setting. {check['impact']} "
                f"{risk} "
                + ("A restart may be needed afterwards." if check["restart_required"] else "No restart is needed.")
            ),
        })
    return {
        "items": items,
        "count": len(items),
        "plain": "Nothing to change." if not items else f"{len(items)} setting" + ("s" if len(items) != 1 else "") + " could be strengthened after you approve.",
    }


class HardeningSession:
    def __init__(self, app_dir: Path, data_dir: Path, store, clock, restore: RestoreGuard | None = None, app_version: str = "0.2.0"):
        self.app_dir = Path(app_dir)
        self.data_dir = Path(data_dir)
        self.store = store
        self.clock = clock
        self.app_version = app_version
        self.catalog_root = catmod.catalog_dir(self.app_dir)
        self.restore = restore or RestoreGuard(self.data_dir, clock)
        self.baseline_path = self.data_dir / "stage6-baseline.json"
        self.evidence_path = self.data_dir / "hardening-evidence.json"
        self.last_audit: dict | None = None
        self.last_plan: dict | None = None
        self.preview_states: dict[str, dict] = {}
        self.catalog_error: str | None = None
        self.sleep_grace_s = basemod.DEFAULT_SLEEP_GRACE_S

    def load(self, *, for_write: bool = False) -> dict:
        try:
            cat = catmod.load_catalog(self.catalog_root, verify=True, for_write=for_write)
            self.catalog_error = None
            return cat
        except CatalogError as e:
            self.catalog_error = str(e)
            if for_write:
                raise PolicyError(str(e)) from e
            # Read-only: try to load without trusting writes.
            try:
                return catmod.load_catalog(self.catalog_root, verify=False, for_write=False)
            except CatalogError:
                raise PolicyError(str(e)) from e

    def run_audit(self, inventory: dict | None = None) -> dict:
        cat = self.load(for_write=False)
        result = audit(cat, self.store, inventory)
        result["integrity_ok"] = self.catalog_error is None
        result["integrity_plain"] = (
            "The check list matches the copy that shipped with Home Castle."
            if self.catalog_error is None
            else "The check list does not match the shipped copy. Home Castle will look, but it will not change anything."
        )
        self.last_audit = result
        self.last_plan = plan(result, cat)
        self.preview_states = {}
        for row in result["results"]:
            check = cat["by_id"].get(row["id"])
            if check and check["kind"] == "registry":
                self.preview_states[check["id"]] = self.store.read(check)
        try:
            self.evidence_path.write_text(json.dumps({"audit": result, "plan": self.last_plan}, indent=2), encoding="utf-8")
        except OSError:
            pass
        return result

    def current_plan(self) -> dict:
        if self.last_plan is None:
            self.run_audit(None)
        return self.last_plan or {"items": [], "count": 0, "plain": "Nothing to change."}

    def apply_approved(self, check_ids: list[str] | None = None) -> dict:
        cat = self.load(for_write=True)
        if self.last_audit is None:
            self.run_audit(None)
        wanted = set(check_ids or [i["id"] for i in (self.last_plan or {}).get("items") or []])
        journal = UndoJournal(self.data_dir, cat, self.store, clock=self.clock)
        journal.acquire()
        applied = []
        try:
            self.restore.ensure(required=True)
            for item in (self.last_plan or {}).get("items") or []:
                if item["id"] not in wanted:
                    continue
                check = cat["by_id"][item["id"]]
                live = self.store.read(check)
                preview = self.preview_states.get(check["id"])
                prepared = journal.prepare(check, live, preview_before=preview)
                try:
                    self.store.write(check, check["expected"], check.get("value_type"))
                    after = self.store.read(check)
                    status = "Verified" if after.get("exists") and after.get("value") == check["expected"] else "Failed"
                    if check.get("restart_required") and status == "Verified":
                        status = "PendingReboot"
                    journal.finish(prepared, after, status)
                    applied.append({"id": check["id"], "status": status, "plain": check["title"]})
                except Exception:
                    journal.finish(prepared, self.store.read(check), "Failed")
                    raise
        except (RestoreError, JournalError, PolicyError):
            raise
        finally:
            journal.release()
        self.run_audit(None)
        return {"applied": applied, "plain": f"{len(applied)} setting" + ("s" if len(applied) != 1 else "") + " changed."}

    def undo_last(self) -> dict:
        cat = self.load(for_write=True)
        journal = UndoJournal(self.data_dir, cat, self.store, clock=self.clock)
        journal.acquire()
        try:
            results = journal.undo(cat["by_id"])
        finally:
            journal.release()
        conflicts = [r for r in results if r["status"] == "conflict"]
        return {
            "results": results,
            "conflicts": conflicts,
            "plain": (
                "Undo stopped on a setting that changed later. Nothing else was overwritten."
                if conflicts else "Undo finished."
            ),
        }

    def current_snapshot(self, inventory: dict | None, now_iso: str) -> dict:
        checks = (self.last_audit or {}).get("results") or []
        machine = (self.last_audit or {}).get("machine") or (self.store.machine() if hasattr(self.store, "machine") else {})
        return basemod.snapshot(checks=checks, inventory=inventory, machine=machine, app_version=self.app_version, now=now_iso)

    def save_watch_snapshot(self, inventory: dict | None, now_iso: str) -> dict:
        snap = self.current_snapshot(inventory, now_iso)
        basemod.save_baseline(self.baseline_path, snap)
        return snap

    def compare_watch(self, inventory: dict | None, now_iso: str, now_ts: float) -> dict:
        snap = self.current_snapshot(inventory, now_iso)
        base = basemod.load_baseline(self.baseline_path)
        return basemod.compare(snap, base, now=now_ts, sleep_grace_s=self.sleep_grace_s)

    def view(self, inventory: dict | None, now_iso: str, now_ts: float) -> dict:
        audit_result = self.last_audit
        plan_result = self.last_plan
        watch = self.compare_watch(inventory, now_iso, now_ts) if audit_result else {
            "has_baseline": False, "plain": "Run a look-around first.",
            "checks": {"new_failures": [], "resolved": [], "regressions": [], "stable": []},
            "devices": {"events": [], "sleeping": []},
        }
        posture = (audit_result or {}).get("posture") or {"score": None, "label": "Not checked yet", "plain": "Not checked yet"}
        return {
            "integrity_ok": self.catalog_error is None,
            "integrity_plain": (audit_result or {}).get("integrity_plain"),
            "posture": posture,
            "plan": plan_result or {"items": [], "count": 0, "plain": "Nothing to change."},
            "watch": watch,
            "fail_count": (audit_result or {}).get("fail_count") or 0,
        }
