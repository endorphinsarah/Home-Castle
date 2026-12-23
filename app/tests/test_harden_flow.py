import json
import shutil
from pathlib import Path

import pytest

from conftest import run_inventory, wait_job
from errors import PolicyError
from hoststate import MemoryStore
from restore import RestoreGuard

APP = Path(__file__).resolve().parents[1]


def _windows_store():
    return MemoryStore({
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile", "EnableFirewall"): (0, "dword"),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"): (1, "dword"),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1"): (1, "dword"),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun"): (255, "dword"),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon"): ("0", "string"),
        ("HKLM", "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast"): (1, "dword"),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"): (1, "dword"),
        ("HKLM", "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "AlwaysInstallElevated"): (0, "dword"),
    }, os_name="Windows", edition="Home", build=22631)


def test_audit_runs_after_inventory_and_stays_look_only(make):
    store = _windows_store()
    b = make(host_store=store)
    run_inventory(b)
    st = b.state()
    assert st["hardening"]["posture"]["score"] is not None
    assert st["hardening"]["plan"]["count"] >= 1
    assert store.writes == []
    assert (b.run_dir / "hardening-audit.json").is_file()
    assert (b.run_dir / "stage6-diff.json").is_file()


def test_apply_requires_approval_and_writes_journal(make, tmp_path):
    store = _windows_store()
    created = {"n": 0}
    guard = RestoreGuard(tmp_path, lambda: 1000.0, creator=lambda: created.__setitem__("n", created["n"] + 1) or True, lister=lambda: [])
    b = make(host_store=store, restore_guard=guard)
    run_inventory(b)
    writes_before = list(store.writes)
    prop = b.harden_apply_propose()
    assert prop["plain"] and "Approve" in prop["plain"]
    assert store.writes == writes_before
    b.approve(prop["id"])
    job = wait_job(b)
    assert job["status"] == "done", job
    assert created["n"] == 1
    assert store.read(b.harden.load()["by_id"]["windows.firewall.enabled"])["value"] == 1
    assert (tmp_path / "undo-journal.jsonl").is_file()
    originals = json.loads((tmp_path / "undo-originals.json").read_text(encoding="utf-8"))
    assert originals


def test_apply_fails_closed_when_catalog_tampered(make, tmp_path):
    store = _windows_store()
    b = make(host_store=store)
    run_inventory(b)
    # Point the session at a tampered copy.
    dest = tmp_path / "catalog-copy"
    shutil.copytree(APP / "catalog", dest)
    rules = dest / "rules.json"
    data = json.loads(rules.read_text(encoding="utf-8"))
    data["checks"][0]["title"] = "tampered"
    rules.write_text(json.dumps(data), encoding="utf-8")
    b.harden.catalog_root = dest
    prop = b.harden_apply_propose()
    b.approve(prop["id"])
    job = wait_job(b)
    assert job["status"] == "error"
    assert store.writes == []


def test_apply_fails_closed_when_restore_point_fails(make, tmp_path):
    store = _windows_store()
    guard = RestoreGuard(tmp_path, lambda: 1000.0, creator=lambda: False, lister=lambda: [])
    b = make(host_store=store, restore_guard=guard)
    run_inventory(b)
    prop = b.harden_apply_propose()
    b.approve(prop["id"])
    job = wait_job(b)
    assert job["status"] == "error"
    assert store.writes == []


def test_undo_conflict_is_surfaced(make, tmp_path):
    store = _windows_store()
    guard = RestoreGuard(tmp_path, lambda: 1000.0, creator=lambda: True, lister=lambda: [])
    b = make(host_store=store, restore_guard=guard)
    run_inventory(b)
    prop = b.harden_apply_propose()
    b.approve(prop["id"])
    assert wait_job(b)["status"] == "done"
    autorun = b.harden.load()["by_id"]["windows.autorun.disabled"]
    store.write(autorun, 0, "dword")
    undo = b.harden_undo_propose()
    b.approve(undo["id"])
    assert wait_job(b)["status"] == "done"
    assert store.read(autorun)["value"] == 0


def test_save_baseline_requires_approval_and_then_diffs(make, tmp_path):
    store = _windows_store()
    b = make(host_store=store)
    run_inventory(b)
    assert not (tmp_path / "stage6-baseline.json").is_file()
    prop = b.baseline_save_propose()
    b.approve(prop["id"])
    assert wait_job(b)["status"] == "done"
    assert (tmp_path / "stage6-baseline.json").is_file()
    watch = b.state()["hardening"]["watch"]
    assert watch["has_baseline"] is True


def test_model_cannot_propose_hardening_writes(make):
    b = make(host_store=_windows_store())
    b.confirm_home(0)
    with pytest.raises(PolicyError, match="may not suggest"):
        b._make_proposal("apply_hardening", {}, "model")


def test_stage_tracker_stays_compatible_after_hardening_audit(make):
    b = make(host_store=_windows_store())
    run_inventory(b, ports=False)
    s = b.stages()
    assert s[0]["status"] == "done" and s[5]["status"] == "locked"
    assert all(x["status"] == "locked" for x in s[1:5])
