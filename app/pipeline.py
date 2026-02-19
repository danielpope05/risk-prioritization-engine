import json
from typing import Dict, List
from .scoring import compute_risk, assign_tier

RECOMMENDATIONS = {
    "Authentication": "Enforce MFA, strengthen password policy, and apply rate limiting.",
    "Identity & Access Management": "Review privileged access, enforce least privilege, and audit permissions.",
    "Cloud Security": "Restrict public access, review storage permissions, and enable access logging.",
    "Vulnerability Management": "Apply patches immediately and enforce patch SLAs for exposed systems."
}

def build_reason_codes(asset: dict, finding: dict) -> list[str]:
    reasons = []

    if asset.get("internet_facing", False):
        reasons.append("Internet-facing asset")

    if finding.get("exposure") == "External":
        reasons.append("Externally exposed finding")

    cvss = float(finding.get("cvss", 0.0))
    if cvss >= 9.0:
        reasons.append("Very high CVSS (9.0+)")
    elif cvss >= 7.0:
        reasons.append("High CVSS (7.0+)")

    if finding.get("exploit_available", False):
        reasons.append("Exploit available")

    if finding.get("observed_in_logs", False):
        reasons.append("Suspicious activity observed")

    if finding.get("detection_gap", False):
        reasons.append("Detection gap present")

    control_coverage = int(finding.get("control_coverage", 3))
    if control_coverage <= 2:
        reasons.append("Weak control coverage")
    elif control_coverage >= 4:
        reasons.append("Strong control coverage (reduces risk)")

    crit = int(asset.get("criticality", 3))
    if crit >= 4:
        reasons.append("Business critical asset")

    sens = int(asset.get("data_sensitivity", 3))
    if sens >= 4:
        reasons.append("Sensitive data at risk")

    return reasons


def top_drivers_from_breakdown(breakdown: dict) -> list[str]:
    """
    Pick a few short 'drivers' from breakdown signals.
    """
    s = breakdown.get("signals", {})
    drivers = []

    if s.get("internet_facing"):
        drivers.append("Internet-facing increases likelihood")

    if s.get("exploit_available"):
        drivers.append("Exploit available increases likelihood")

    if s.get("observed_in_logs"):
        drivers.append("Observed activity increases likelihood")

    if s.get("exposure") == "External":
        drivers.append("External exposure increases risk")

    if s.get("detection_gap"):
        drivers.append("Detection gap increases risk")

    cc = s.get("control_coverage", 3)
    if isinstance(cc, int) and cc <= 2:
        drivers.append("Low control coverage increases risk")

    if s.get("criticality", 3) >= 4:
        drivers.append("High criticality increases impact")

    if s.get("data_sensitivity", 3) >= 4:
        drivers.append("High sensitivity increases impact")

    # return only top 3
    return drivers[:3]



def get_recommendation(category: str) -> str:
    return RECOMMENDATIONS.get(category, "Review security controls and apply appropriate mitigations.")

def load_json(path: str) -> Dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def run_pipeline(input_path: str) -> List[Dict]:
    """
    Expects JSON structure:
    {
      "assets": [...],
      "findings": [...]
    }
    """
    data = load_json(input_path)
    assets = {a["id"]: a for a in data["assets"]}

    results = []
    for f in data["findings"]:
        asset = assets.get(f["asset_id"])
        if not asset:
            continue

        score, breakdown = compute_risk(asset, f)
        tier = assign_tier(score)

        results.append({
            "ID": f.get("id"),
            "Title": f.get("title"),
            "Category": f.get("category"),
            "Asset": asset.get("name"),
            "Score (0-100)": score,
            "Tier": tier,
            "Recommendation": get_recommendation(f.get("category", "")),
            "Confidence": f.get("confidence", 1.0),
            "Reason Codes": build_reason_codes(asset, f),
            "Top Drivers": top_drivers_from_breakdown(breakdown),
            "Score Breakdown": breakdown
            
        })

    results.sort(key=lambda x: x["Score (0-100)"], reverse=True)
    return results
