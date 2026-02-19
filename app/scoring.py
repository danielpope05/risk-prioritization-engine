from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Tuple

def clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))

@dataclass
class RiskConfig:
    # likelihood weights
    w_likelihood: Dict[str, float] = None
    # impact weights
    w_impact: Dict[str, float] = None

    def __post_init__(self):
        if self.w_likelihood is None:
            self.w_likelihood = {
                "cvss": 0.45,
                "exploit_available": 0.25,
                "internet_facing": 0.20,
                "observed_in_logs": 0.10,
            }
        if self.w_impact is None:
            self.w_impact = {
                "criticality": 0.55,
                "data_sensitivity": 0.45,
            }

DEFAULT_CONFIG = RiskConfig()

def compute_risk(asset: dict, finding: dict, config: RiskConfig = DEFAULT_CONFIG) -> Tuple[float, dict]:
    """
    Returns: (score_0_100, breakdown)
    """

    # ---------- Likelihood ----------
    cvss = float(finding.get("cvss", 0.0))
    cvss_norm = clamp(cvss / 10.0, 0.0, 1.0)

    exploit = 1.0 if finding.get("exploit_available", False) else 0.0
    observed = 1.0 if finding.get("observed_in_logs", False) else 0.0
    internet = 1.0 if asset.get("internet_facing", False) else 0.0

    wl = config.w_likelihood
    likelihood = (
        wl["cvss"] * cvss_norm +
        wl["exploit_available"] * exploit +
        wl["internet_facing"] * internet +
        wl["observed_in_logs"] * observed
    )
    likelihood = clamp(likelihood, 0.0, 1.0)

    # ---------- Impact ----------
    crit = int(asset.get("criticality", 3))   # 1-5
    sens = int(asset.get("data_sensitivity", 3))  # 1-5
    crit_norm = clamp((crit - 1) / 4.0, 0.0, 1.0)
    sens_norm = clamp((sens - 1) / 4.0, 0.0, 1.0)

    wi = config.w_impact
    impact = wi["criticality"] * crit_norm + wi["data_sensitivity"] * sens_norm
    impact = clamp(impact, 0.0, 1.0)

    # ---------- Modifiers (your idea, but cleaner) ----------
    score_raw = likelihood * impact  # 0..1

    exposure = finding.get("exposure", "Internal")
    if exposure == "External":
        score_raw *= 1.30

    control_coverage = int(finding.get("control_coverage", 3))  # 1-5
    if control_coverage <= 2:
        score_raw *= 1.10
    elif control_coverage >= 4:
        score_raw *= 0.70

    if finding.get("detection_gap", False):
        score_raw *= 1.15

    confidence = float(finding.get("confidence", 1.0))  # 0..1
    confidence = clamp(confidence, 0.0, 1.0)
    score_raw *= confidence

    score_raw = clamp(score_raw, 0.0, 1.0)

    # stable 0–100 scoring (not dependent on max of dataset)
    score = round(score_raw * 100.0, 2)

    breakdown = {
        "score_raw_0_1": round(score_raw, 4),
        "likelihood_0_1": round(likelihood, 4),
        "impact_0_1": round(impact, 4),
        "signals": {
            "cvss": cvss,
            "exploit_available": bool(finding.get("exploit_available", False)),
            "observed_in_logs": bool(finding.get("observed_in_logs", False)),
            "internet_facing": bool(asset.get("internet_facing", False)),
            "criticality": crit,
            "data_sensitivity": sens,
            "exposure": exposure,
            "control_coverage": control_coverage,
            "detection_gap": bool(finding.get("detection_gap", False)),
            "confidence": confidence,
        },
        "weights": {
            "likelihood": wl,
            "impact": wi,
        }
    }

    return score, breakdown

def assign_tier(score_0_100: float) -> str:
    if score_0_100 >= 80:
        return "Critical"
    if score_0_100 >= 60:
        return "High"
    if score_0_100 >= 30:
        return "Medium"
    return "Low"
