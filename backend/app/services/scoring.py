from collections import Counter

# Base score per severity on a 0-10 scale (CVSS-style bands)
BASE = {"critical": 9.5, "high": 8.0, "medium": 5.0, "low": 2.5, "info": 0.5}
ORDER = ["critical", "high", "medium", "low", "info"]


def score_finding(f: dict) -> float:
    score = BASE.get(f.get("severity", "info"), 0.5)
    # Small bump when a risky service is exposed or the scanner gave real evidence
    if f.get("source") == "nmap" and f.get("severity") in ("medium", "high"):
        score += 0.5
    if f.get("evidence") and f.get("severity") not in ("info", None):
        score += 0.3
    return round(min(score, 10.0), 1)


def rating(score: float) -> str:
    if score >= 9: return "critical"
    if score >= 7: return "high"
    if score >= 4: return "medium"
    if score >= 1: return "low"
    return "info"


def summarise(findings) -> dict:
    """findings: list of Finding rows. Groups repeated ZAP/Nuclei alerts by title."""
    counts = Counter(f.severity for f in findings)
    groups = {}
    for f in findings:
        g = groups.setdefault((f.title, f.severity), {"title": f.title, "severity": f.severity,
                                                      "score": f.score, "source": f.source,
                                                      "instances": 0, "remediation": f.remediation})
        g["instances"] += 1
        g["score"] = max(g["score"], f.score)
    top = sorted(groups.values(), key=lambda g: g["score"], reverse=True)
    worst = max((f.score for f in findings), default=0.0)
    return {
        "total": len(findings),
        "by_severity": {s: counts.get(s, 0) for s in ORDER},
        "overall_score": worst,
        "overall_rating": rating(worst),
        "top_issues": top[:10],
    }
