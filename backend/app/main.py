from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session
from datetime import datetime
from .db import Base, engine, get_db, SessionLocal
from . import models
from .services.orchestrator import run_scan, SCANNERS
from .services.scoring import summarise
from fastapi.responses import Response
from .services.report import build_report
from contextlib import asynccontextmanager
from pydantic import Field
from .services import scheduler as sched
from fastapi.middleware.cors import CORSMiddleware
from .services.report import latest_scans
import os
from .scanners.nmap import split_address

ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_TARGET_HOSTS", "").split(",") if h.strip()]

Base.metadata.create_all(bind=engine)
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Scans that were running when the server stopped can never finish
    db = SessionLocal()
    try:
        db.query(models.Scan).filter(
            models.Scan.status.in_(["pending", "running"])
        ).update({"status": "failed", "finished_at": datetime.utcnow()},
                 synchronize_session=False)
        db.commit()
    finally:
        db.close()
    sched.scheduler.start()
    sched.load_all()
    yield
    sched.scheduler.shutdown(wait=False)


app = FastAPI(title="Shield VulnScan", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class TargetIn(BaseModel):
    name: str
    address: str
    authorised: bool = False


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/targets")
def add_target(data: TargetIn, db: Session = Depends(get_db)):
    host, _ = split_address(data.address)
    if ALLOWED_HOSTS and host not in ALLOWED_HOSTS:
        raise HTTPException(400, "This server only scans approved demo targets")
    if not data.authorised:
        raise HTTPException(400, "Target must be marked as authorised")
    t = models.Target(**data.model_dump())
    db.add(t)
    db.commit()
    db.refresh(t)
    return {"id": t.id, "name": t.name, "address": t.address}


@app.get("/targets")
def list_targets(db: Session = Depends(get_db)):
    return db.query(models.Target).all()

class ScanIn(BaseModel):
    target_id: int
    tool: str = "nmap"


@app.post("/scans")
def start_scan(data: ScanIn, background_tasks: BackgroundTasks,
               db: Session = Depends(get_db)):
    target = db.get(models.Target, data.target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    if not target.authorised:
        raise HTTPException(400, "Target is not authorised")
    if data.tool not in SCANNERS:
        raise HTTPException(400, f"Unknown tool. Available: {list(SCANNERS)}")
    scan = models.Scan(target_id=target.id, tool=data.tool)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(run_scan, scan.id)
    return {"id": scan.id, "status": scan.status}


@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"id": scan.id, "tool": scan.tool, "status": scan.status,
            "started_at": scan.started_at, "finished_at": scan.finished_at,
            "findings": len(scan.findings)}


@app.get("/findings")
def list_findings(scan_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(models.Finding)
    if scan_id:
        q = q.filter(models.Finding.scan_id == scan_id)
    return q.order_by(models.Finding.score.desc()).all()

@app.get("/scans/{scan_id}/summary")
def scan_summary(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"scan_id": scan.id, "tool": scan.tool, "status": scan.status,
            "target": scan.target.name, **summarise(scan.findings)}


@app.get("/targets/{target_id}/report.pdf")
def target_report(target_id: int, db: Session = Depends(get_db)):
    target = db.get(models.Target, target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    pdf = build_report(target)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="vulnscan-report-{target_id}.pdf"'})


class ScheduleIn(BaseModel):
    target_id: int
    tool: str = "nmap"
    interval_minutes: int = Field(ge=1, le=10080)


@app.post("/schedules")
def create_schedule(data: ScheduleIn, db: Session = Depends(get_db)):
    target = db.get(models.Target, data.target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    if not target.authorised:
        raise HTTPException(400, "Target is not authorised")
    if data.tool not in SCANNERS:
        raise HTTPException(400, f"Unknown tool. Available: {list(SCANNERS)}")
    sch = models.Schedule(**data.model_dump())
    db.add(sch)
    db.commit()
    db.refresh(sch)
    sched.add_job(sch)
    return {"id": sch.id, "tool": sch.tool, "interval_minutes": sch.interval_minutes}


@app.get("/schedules")
def list_schedules(db: Session = Depends(get_db)):
    return [{"id": s.id, "target": s.target.name, "tool": s.tool,
             "interval_minutes": s.interval_minutes, "enabled": s.enabled}
            for s in db.query(models.Schedule).all()]


@app.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, db: Session = Depends(get_db)):
    sch = db.get(models.Schedule, schedule_id)
    if not sch:
        raise HTTPException(404, "Schedule not found")
    sched.remove_job(sch.id)
    db.delete(sch)
    db.commit()
    return {"deleted": schedule_id}


@app.get("/scans")
def list_scans(target_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(models.Scan)
    if target_id:
        q = q.filter(models.Scan.target_id == target_id)
    return [{"id": s.id, "target_id": s.target_id, "tool": s.tool, "status": s.status,
             "started_at": s.started_at, "finished_at": s.finished_at,
             "findings": len(s.findings)}
            for s in q.order_by(models.Scan.id.desc()).limit(50)]


@app.get("/targets/{target_id}/summary")
def target_summary(target_id: int, db: Session = Depends(get_db)):
    target = db.get(models.Target, target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    scans = latest_scans(target)
    findings = [f for s in scans for f in s.findings]
    return {"target": target.name, "scans_included": [s.id for s in scans],
            **summarise(findings)}
