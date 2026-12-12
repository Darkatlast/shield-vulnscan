import logging
from datetime import datetime
from app.services.owasp import owasp_for
from ..db import SessionLocal
from .. import models
from ..scanners.nmap import run_nmap
from ..scanners.nuclei import run_nuclei
from ..scanners.zap import run_zap
from .scoring import score_finding

log = logging.getLogger("vulnscan")

SCANNERS = {"nmap": run_nmap, "nuclei": run_nuclei, "zap": run_zap}


def run_scan(scan_id: int):
    db = SessionLocal()
    try:
        scan = db.get(models.Scan, scan_id)
        scan.status = "running"
        scan.started_at = datetime.utcnow()
        db.commit()

        status = "completed"
        try:
            results = SCANNERS[scan.tool](scan.target.address)
            for r in results:
                r["score"] = score_finding(r)
                tags = r.pop("tags", None)
                r["owasp_category"] = (
                    "Network exposure (not in Top 10)"
                    if r.get("source") == "nmap"
                    else owasp_for(r.get("cwe"), tags)
                )
                db.add(models.Finding(scan_id=scan.id, **r))
        except RuntimeError as e:        # expected failures, e.g. target unreachable
            log.warning("Scan %s failed: %s", scan_id, e)
            status = "failed"
        except Exception:                # real bugs: keep the full traceback
            log.exception("Scan %s failed", scan_id)
            status = "failed"

        if status == "failed":
            db.rollback()                # drop any half-saved findings
        scan = db.get(models.Scan, scan_id)
        scan.status = status
        scan.finished_at = datetime.utcnow()
        db.commit()
    finally:
        db.close()
