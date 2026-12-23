import json
from pathlib import Path

import pytest

import catalog as catmod
from hoststate import MemoryStore
from undo import JournalError, UndoJournal

APP = Path(__file__).resolve().parents[1]


def _setup(tmp_path, values=None):
    cat = catmod.load_catalog(APP / "catalog")
    store = MemoryStore(values or {})
    journal = UndoJournal(tmp_path, cat, store, clock=lambda: 1000.0)
    check = cat["by_id"]["windows.firewall.enabled"]
    return cat, store, journal, check


def test_journal_write_failure_aborts_before_change(tmp_path, monkeypatch):
    cat, store, journal, check = _setup(tmp_path)
    before = store.read(check)

    def boom(row):
        raise JournalError("Home Castle could not save the undo note, so it did not change this setting.")

    monkeypatch.setattr(journal, "_append", boom)
    with pytest.raises(JournalError):
        journal.prepare(check, before)
    assert store.writes == []


def test_originally_absent_only_on_first_touch(tmp_path):
    cat, store, journal, check = _setup(tmp_path)
    first = store.read(check)
    assert first["exists"] is False
    original = journal.remember_original(check, first)
    assert original["originally_absent"] is True
    store.write(check, 1, "dword")
    second = store.read(check)
    again = journal.remember_original(check, second)
    assert again["originally_absent"] is True
    assert again["exists"] is False
    saved = json.loads((tmp_path / "undo-originals.json").read_text(encoding="utf-8"))
    key = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\\EnableFirewall"
    assert saved[key]["originally_absent"] is True
    assert saved[key]["exists"] is False


def test_undo_deletes_originally_absent_value(tmp_path):
    cat, store, journal, check = _setup(tmp_path)
    before = store.read(check)
    prepared = journal.prepare(check, before)
    store.write(check, 1, "dword")
    journal.finish(prepared, store.read(check), "Verified")
    results = journal.undo(cat["by_id"])
    assert results[0]["status"] == "restored"
    assert store.read(check)["exists"] is False


def test_undo_conflict_does_not_overwrite_later_change(tmp_path):
    cat = catmod.load_catalog(APP / "catalog")
    check = cat["by_id"]["windows.autorun.disabled"]
    values = {("HKLM", check["path"], check["name"]): (145, "dword")}
    store = MemoryStore(values)
    journal = UndoJournal(tmp_path, cat, store, clock=lambda: 1000.0)
    before = store.read(check)
    prepared = journal.prepare(check, before)
    store.write(check, 255, "dword")
    journal.finish(prepared, store.read(check), "Verified")
    store.write(check, 0, "dword")  # someone else changed it later to a third value
    results = journal.undo(cat["by_id"])
    assert results[0]["status"] == "conflict"
    assert store.read(check)["value"] == 0


def test_undo_rejects_targets_not_in_catalog(tmp_path):
    cat, store, journal, check = _setup(tmp_path)
    before = store.read(check)
    prepared = journal.prepare(check, before)
    store.write(check, 1, "dword")
    journal.finish(prepared, store.read(check), "Verified")
    rows = journal.load_entries()
    tampered = dict(rows[-1])
    tampered["target"] = "HKLM\\SOFTWARE\\Evil\\Value"
    tampered["check_id"] = "not.a.real.check"
    (tmp_path / "undo-journal.jsonl").write_text(json.dumps(tampered) + "\n", encoding="utf-8")
    results = journal.undo(cat["by_id"])
    assert results[0]["status"] == "rejected"
    assert store.read(check)["value"] == 1


def test_preview_mismatch_refuses_change(tmp_path):
    values = {("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile", "EnableFirewall"): (0, "dword")}
    cat, store, journal, check = _setup(tmp_path, values)
    preview = store.read(check)
    store.write(check, 1, "dword")
    with pytest.raises(Exception, match="changed since the preview"):
        journal.prepare(check, store.read(check), preview_before=preview)
