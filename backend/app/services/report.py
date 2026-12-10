from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from weasyprint import HTML

from .scoring import summarise

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
env = Environment(loader=FileSystemLoader(TEMPLATE_DIR),
                  autoescape=select_autoescape(["html"]))


def latest_scans(target):
    """Latest completed scan per tool."""
    latest = {}
    for s in sorted(target.scans, key=lambda s: s.id):
        if s.status == "completed":
            latest[s.tool] = s
    return list(latest.values())


def group_findings(findings):
    groups = {}
    for f in findings:
        g = groups.setdefault((f.source, f.title, f.severity), {
            "title": f.title, "severity": f.severity, "source": f.source,
            "score": f.score, "description": f.description,
            "remediation": f.remediation, "locations": [], "instances": 0,
        })
        g["instances"] += 1
        g["score"] = max(g["score"], f.score)
        if f.location and f.location not in g["locations"]:
            g["locations"].append(f.location)
    return sorted(groups.values(), key=lambda g: g["score"], reverse=True)


def build_report(target) -> bytes:
    scans = latest_scans(target)
    findings = [f for s in scans for f in s.findings]
    html = env.get_template("report.html").render(
        target=target,
        scans=scans,
        summary=summarise(findings),
        groups=group_findings(findings),
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )
    return HTML(string=html).write_pdf()
