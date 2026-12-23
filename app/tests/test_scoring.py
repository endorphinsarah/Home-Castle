import scoring as scoremod


def test_posture_score_all_pass_is_six():
    rows = [{"status": "pass", "severity": "high", "applicable": True} for _ in range(4)]
    out = scoremod.posture_score(rows)
    assert out["score"] == 6.0 and out["label"] == "Looking solid"


def test_posture_score_nothing_passed_is_one():
    rows = [{"status": "fail", "severity": "high", "applicable": True} for _ in range(3)]
    out = scoremod.posture_score(rows)
    assert out["score"] == 1.0


def test_failed_low_still_earns_partial_credit():
    rows = [
        {"status": "pass", "severity": "high", "applicable": True},
        {"status": "fail", "severity": "low", "applicable": True},
    ]
    out = scoremod.posture_score(rows)
    # achieved = 4 + 2 = 6; total*4 = 8; 6/8*5+1 = 4.75
    assert out["score"] == 4.75


def test_unknown_and_skipped_are_not_counted_as_pass():
    rows = [
        {"status": "unknown", "severity": "high", "applicable": True},
        {"status": "skipped", "severity": "high", "applicable": False},
        {"status": "pass", "severity": "low", "applicable": True},
    ]
    out = scoremod.posture_score(rows)
    assert out["total"] == 1 and out["passed"] == 1


def test_diminishing_returns_example_and_cap():
    # Published example: [70,70,50,40,40] lands near 84.20
    score = scoremod.combine_signals([70, 70, 50, 40, 40])
    assert 84.0 <= score <= 84.4
    assert scoremod.combine_signals([100, 100, 100, 100]) <= 100
    assert scoremod.combine_signals([20, 20, 20, 20, 20]) < 40


def test_alert_needs_one_strong_signal():
    weak = [{"score": 70, "reason": "hint a"}, {"score": 70, "reason": "hint b"}, {"score": 70, "reason": "hint c"}]
    out = scoremod.score_finding(weak)
    assert out["score"] > 80
    assert out["level"] != "alert"
    strong = [{"score": 80, "reason": "clear problem"}, {"score": 40, "reason": "hint"}]
    top = scoremod.score_finding(strong)
    assert top["level"] == "alert"
    assert len(top["reasons"]) <= 2
    assert len(top["evidence"]) == 2


def test_negative_scores_lower_known_good_items():
    plain = scoremod.combine_signals([50])
    lowered = scoremod.combine_signals([50, -30])
    assert lowered < plain


def test_exposure_ranking_puts_lan_high_first():
    rows = [
        {"id": "a", "severity": "low", "exposure": "host", "status": "fail"},
        {"id": "b", "severity": "high", "exposure": "lan", "status": "fail"},
    ]
    ranked = scoremod.rank_findings(rows, {"listening": True})
    assert ranked[0]["id"] == "b"
