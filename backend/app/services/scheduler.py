from apscheduler.jobstores.base import JobLookupError
from apscheduler.schedulers.background import BackgroundScheduler

from ..db import SessionLocal
from .. import models
from .orchestrator import run_scan

scheduler = BackgroundScheduler()


def _job(schedule_id: int):
    db = SessionLocal()
    try:
        sch = db.get(models.Schedule, schedule_id)
        # Re-check authorisation every time, not just when the schedule was created
        if not sch or not sch.enabled or not sch.target.authorised:
            return
        scan = models.Scan(target_id=sch.target_id, tool=sch.tool)
        db.add(scan)
        db.commit()
        scan_id = scan.id
    finally:
        db.close()
    run_scan(scan_id)


def add_job(sch: models.Schedule):
    scheduler.add_job(
        _job, "interval", minutes=sch.interval_minutes, args=[sch.id],
        id=f"schedule-{sch.id}", replace_existing=True,
        max_instances=1, coalesce=True,   # never run two copies of the same job
    )


def remove_job(schedule_id: int):
    try:
        scheduler.remove_job(f"schedule-{schedule_id}")
    except JobLookupError:
        pass


def load_all():
    db = SessionLocal()
    try:
        for sch in db.query(models.Schedule).filter_by(enabled=True).all():
            add_job(sch)
    finally:
        db.close()
