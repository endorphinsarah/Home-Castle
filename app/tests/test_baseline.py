import baseline as basemod


def test_check_buckets_new_resolved_regression_stable():
    baseline = [
        {"id": "a", "status": "fail", "severity": "high"},
        {"id": "b", "status": "pass", "severity": "medium"},
        {"id": "c", "status": "pass", "severity": "low"},
        {"id": "d", "status": "fail", "severity": "low"},
    ]
    current = [
        {"id": "a", "status": "pass", "severity": "high"},   # resolved
        {"id": "b", "status": "fail", "severity": "medium"},  # regression
        {"id": "c", "status": "pass", "severity": "low"},     # stable
        {"id": "d", "status": "fail", "severity": "low"},     # stable fail
        {"id": "e", "status": "fail", "severity": "high"},    # new failure
    ]
    out = basemod.diff_checks(current, baseline)
    assert [r["id"] for r in out["resolved"]] == ["a"]
    assert [r["id"] for r in out["regressions"]] == ["b"]
    assert [r["id"] for r in out["new_failures"]] == ["e"]
    assert {r["id"] for r in out["stable"]} == {"c", "d"}


def test_lan_events_and_sleep_grace():
    baseline = [
        {"key": "mac:aa", "ip": "192.168.1.10", "mac": "aa", "last_seen": 1000.0},
        {"key": "mac:bb", "ip": "192.168.1.11", "mac": "bb", "last_seen": 1000.0},
        {"key": "mac:cc", "ip": "192.168.1.12", "mac": "cc", "last_seen": 10.0},
    ]
    current = [
        {"key": "mac:aa", "ip": "192.168.1.50", "mac": "aa"},
        {"key": "mac:dd", "ip": "192.168.1.13", "mac": "dd"},
    ]
    out = basemod.diff_devices(current, baseline, now=1100.0, sleep_grace_s=200.0)
    kinds = {e["kind"] for e in out["events"]}
    assert "new_device" in kinds and "ip_changed" in kinds and "device_down" in kinds
    assert any(e["key"] == "mac:cc" for e in out["events"] if e["kind"] == "device_down")
    assert any(s["key"] == "mac:bb" for s in out["sleeping"])
    assert not any(e.get("key") == "mac:bb" for e in out["events"])


def test_compare_without_baseline_is_plain():
    snap = basemod.snapshot(checks=[], inventory={"devices": []}, machine={}, app_version="0.2.0", now="t")
    out = basemod.compare(snap, None, now=1.0)
    assert out["has_baseline"] is False
    assert "snapshot" in out["plain"].lower() or "watch" in out["plain"].lower()
