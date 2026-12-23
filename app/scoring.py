"""Deterministic posture score, exposure ranking, and diminishing-returns alerts.

The 1-6 home posture score is compatible with plain-English labels.
Weak signals cannot stack into a top-level alert: an alert needs at least one
strong reason above 75. At most two plain-English reasons are shown; the full
evidence list is kept for the local helper.
"""
from __future__ import annotations

SEVERITY_CREDIT = {"high": 0, "medium": 1, "low": 2, "info": 2}
SEVERITY_WEIGHT = {"high": 30, "medium": 18, "low": 8, "info": 2}
EXPOSURE_WEIGHT = {"internet": 12, "lan": 5, "host": 0}

POSTURE_LABELS = (
    (5.0, "Looking solid"),
    (3.5, "Getting stronger"),
    (2.0, "Needs care"),
    (0.0, "Needs attention"),
)


def posture_label(score: float) -> str:
    for threshold, label in POSTURE_LABELS:
        if score >= threshold:
            return label
    return "Needs attention"


def posture_score(results: list[dict]) -> dict:
    """Hardening-style 1.00-6.00 score. Failed high checks earn no credit."""
    scored = [r for r in results if r.get("status") in ("pass", "fail") and r.get("applicable", True)]
    total = len(scored)
    if total == 0:
        return {"score": 1.0, "label": posture_label(1.0), "passed": 0, "failed": 0, "total": 0, "plain": "1.0 of 6"}
    achieved = 0
    passed = failed = 0
    for row in scored:
        if row["status"] == "pass":
            achieved += 4
            passed += 1
        else:
            failed += 1
            achieved += SEVERITY_CREDIT.get(row.get("severity") or "medium", 1)
    if passed == 0:
        score = 1.0
    else:
        score = (achieved / (total * 4)) * 5 + 1
    score = round(min(6.0, max(1.0, score)), 2)
    return {
        "score": score,
        "label": posture_label(score),
        "passed": passed,
        "failed": failed,
        "total": total,
        "plain": f"{score:.1f} of 6",
    }


def priority_score(finding: dict, exposure: dict | None = None) -> int:
    exposure = exposure or {}
    severity = finding.get("severity") or "medium"
    weight = SEVERITY_WEIGHT.get(severity, 10)
    exploit = 25 if finding.get("severity") == "high" else (15 if finding.get("status") == "fail" else 5)
    extra = 5
    kind = finding.get("exposure") or exposure.get("kind") or "host"
    extra += EXPOSURE_WEIGHT.get(kind, 0)
    if exposure.get("internet_facing"):
        extra += 12
    if exposure.get("listening"):
        extra += 5
    asset = int(exposure.get("asset", 5))
    asset_band = max(0, min(15, asset))
    return int(weight + exploit + extra + asset_band)


def rank_findings(findings: list[dict], exposure: dict | None = None) -> list[dict]:
    ranked = []
    for row in findings:
        item = dict(row)
        item["priority"] = priority_score(row, exposure)
        ranked.append(item)
    ranked.sort(key=lambda r: (-int(r["priority"]), r.get("id") or r.get("check") or ""))
    return ranked


def combine_signals(scores: list[float]) -> float:
    """Diminishing-returns combination. Caps at 100. Negatives lower known-good items."""
    positives = sorted((float(s) for s in scores if float(s) > 0), reverse=True)
    negatives = [float(s) for s in scores if float(s) < 0]
    remain = 1.0
    for i, raw in enumerate(positives):
        s = max(0.0, min(100.0, raw))
        remain *= (1.0 - (s / 100.0) / (2 ** i))
    combined = 100.0 * (1.0 - remain)
    for raw in negatives:
        combined += raw
    return round(max(0.0, min(100.0, combined)), 2)


def alert_level(score: float, signals: list[dict]) -> str:
    strong = any(float(s.get("score") or 0) > 75 for s in signals)
    if score > 80 and strong:
        return "alert"
    if score >= 60:
        return "warning"
    if score >= 40:
        return "notice"
    return "ok"


PLAIN_LEVEL = {
    "alert": "Needs attention",
    "warning": "Worth a look",
    "notice": "Good to know",
    "ok": "Looks fine",
}


def score_finding(signals: list[dict], *, max_reasons: int = 2) -> dict:
    """Score one finding from structured signals.

    Each signal: {score: -100..100, reason: plain English, evidence: any}
    """
    clean = []
    for sig in signals or []:
        try:
            value = float(sig.get("score"))
        except (TypeError, ValueError):
            continue
        clean.append({
            "score": max(-100.0, min(100.0, value)),
            "reason": str(sig.get("reason") or "").strip(),
            "evidence": sig.get("evidence"),
        })
    combined = combine_signals([s["score"] for s in clean])
    level = alert_level(combined, clean)
    shown = [s for s in sorted(clean, key=lambda x: -x["score"]) if s["reason"]][: max(0, int(max_reasons))]
    return {
        "score": combined,
        "level": level,
        "plain": PLAIN_LEVEL[level],
        "reasons": [s["reason"] for s in shown],
        "evidence": clean,
    }
