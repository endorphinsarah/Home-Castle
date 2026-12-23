import pytest

from restore import RestoreError, RestoreGuard


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_restore_point_skips_duplicate_within_24h(tmp_path):
    clock = Clock()
    created = {"n": 0}

    def creator():
        created["n"] += 1
        return True

    guard = RestoreGuard(tmp_path, clock, creator=creator, lister=lambda: [])
    first = guard.ensure(required=True)
    assert first["created"] is True and created["n"] == 1
    clock.t += 60
    second = guard.ensure(required=True)
    assert second["skipped"] is True and created["n"] == 1


def test_restore_point_creates_again_after_24h(tmp_path):
    clock = Clock()
    created = {"n": 0}
    guard = RestoreGuard(tmp_path, clock, creator=lambda: created.__setitem__("n", created["n"] + 1) or True, lister=lambda: [])
    guard.ensure(required=True)
    clock.t += 24 * 60 * 60 + 1
    again = guard.ensure(required=True)
    assert again["created"] is True and created["n"] == 2


def test_restore_point_fail_closed(tmp_path):
    guard = RestoreGuard(tmp_path, Clock(), creator=lambda: False, lister=lambda: [])
    with pytest.raises(RestoreError, match="will not change"):
        guard.ensure(required=True)


def test_restore_point_uses_windows_list_for_dedup(tmp_path):
    clock = Clock(2_000_000.0)
    created = {"n": 0}
    guard = RestoreGuard(
        tmp_path, clock,
        creator=lambda: created.__setitem__("n", created["n"] + 1) or True,
        lister=lambda: [{"created": 2_000_000.0 - 100, "desc": "earlier"}],
    )
    out = guard.ensure(required=True)
    assert out["skipped"] is True and created["n"] == 0
