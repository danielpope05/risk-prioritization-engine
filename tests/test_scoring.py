from app.scoring import compute_risk, assign_tier

def test_scoring_higher_for_external_critical():
    asset = {"internet_facing": True, "criticality": 5, "data_sensitivity": 5}
    finding = {
        "cvss": 7.0,
        "exploit_available": True,
        "observed_in_logs": True,
        "exposure": "External",
        "control_coverage": 2,
        "detection_gap": True,
        "confidence": 1.0
    }

    score, breakdown = compute_risk(asset, finding)
    assert score > 60
    assert assign_tier(score) in ["High", "Critical"]
    assert "likelihood_0_1" in breakdown
