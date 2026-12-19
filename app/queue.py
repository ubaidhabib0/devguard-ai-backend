import logging
from datetime import timedelta

from sqlalchemy import and_, or_, select, update

from .archive import ScanError
from .db import Assessment, Session, identifier, utc_now
from .project import github_archive, project_scan
from .website import phishing_scan, website_scan
from .shield_client import scan_origin

log = logging.getLogger(__name__)


def run_job(kind, source, options, archive, progress):
    if kind == "phishing":
        progress(55)
        if options.get("engine") == "shield_service_v1":
            # Source is the validated origin, never the original URL. Missing
            # consent fails closed, and service failures are not clean results.
            return scan_origin(source, assessment_consent=options.get("assessment_consent"),
                               source_had_credentials=False,
                               reputation_consent=options.get("reputation_consent", False))
        return phishing_scan(options.get("analysis_url", source), options["flags"], options["reputation"])
    if kind == "website":
        progress(35)
        return website_scan(options.get("analysis_url", source), options["checks"])
    data = github_archive(source) if kind == "github" else archive
    progress(40)
    return project_scan(data)


def process_one():
    with Session() as db:
        now = utc_now()
        lease_expired = now - timedelta(minutes=5)
        # An expired worker may have stopped after claiming a job. Retire the claim and purge its payload.
        db.execute(
            update(Assessment).where(or_(
                and_(Assessment.status == "processing", Assessment.updated_at < lease_expired),
                and_(Assessment.status == "pending", Assessment.created_at < now - timedelta(hours=1)),
            ))
            .values(status="failed", error_message="The assessment expired before completion. Submit it again.", archive=None, options={}, claim=None, completed_at=now)
        )
        job = db.scalar(
            select(Assessment).where(Assessment.status == "pending")
            .order_by(Assessment.created_at, Assessment.id).limit(1).with_for_update(skip_locked=True)
        )
        if job is None:
            db.commit()
            return False
        claim = identifier()
        claimed = db.execute(
            update(Assessment).where(Assessment.id == job.id, Assessment.status == "pending")
            .values(status="processing", progress=15, claim=claim, updated_at=now)
        )
        if claimed.rowcount != 1:
            db.rollback()
            return False
        job_id, kind, source, options, archive = job.id, job.source_type, job.source_reference, job.options, job.archive
        db.commit()

    def save(**values):
        with Session.begin() as db:
            db.execute(update(Assessment).where(Assessment.id == job_id, Assessment.claim == claim).values(updated_at=utc_now(), **values))

    try:
        results = run_job(kind, source, options, archive, lambda percent: save(progress=percent))
    except ScanError as exc:
        save(status="failed", error_message=str(exc)[:255], archive=None, options={}, claim=None, completed_at=utc_now())
    except Exception:
        log.error("Assessment %s failed unexpectedly", job_id)
        save(status="failed", error_message="The assessment encountered an unexpected processing error.", archive=None, options={}, claim=None, completed_at=utc_now())
    else:
        save(status="completed", progress=100, results=results, archive=None, options={}, claim=None, completed_at=utc_now())
    return True
