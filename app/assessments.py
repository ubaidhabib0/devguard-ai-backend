from datetime import timedelta
from pathlib import PurePath
from typing import Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from .archive import ScanError
from .auth import allowance_for, resolve_user
from .config import MAX_ARCHIVE
from .db import Assessment, User, effective_tier, session_dependency, utc, utc_now
from .project import github_reference
from .reports import export_report
from .shield_client import eligible_origin, service_ready
from .website import CHECKS, parse_url, validate_target

router = APIRouter(prefix="/assessments", tags=["Assessments"])


class URLInput(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class WebsiteInput(URLInput):
    authorized: bool
    checks: set[Literal["transport", "redirects", "headers", "cookies"]] = Field(default_factory=lambda: set(CHECKS), min_length=1)


class PhishingInput(URLInput):
    reputation: bool = False


class ShieldPhishingInput(URLInput):
    model_config = ConfigDict(extra="forbid")
    assessment_consent: StrictBool
    reputation_consent: StrictBool = False


def summary(row, *, details=False):
    data = {key: getattr(row, key) for key in (
        "id", "source_type", "project_name", "source_reference", "status", "progress", "error_message",
        "created_at", "updated_at", "completed_at",
    )}
    for column in ("created_at", "updated_at", "completed_at"):
        if data[column]:
            data[column] = utc(data[column])
    if details:
        data["results"] = row.results
    return data


def visible_url(url):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))[:2048]


def enqueue(db, user, kind, title, source, options=None, data=None):
    now = utc_now()
    window_floor = now - timedelta(days=30)
    # Atomic guarded writes prevent parallel submissions from overspending the quota.
    db.execute(
        update(User).where(User.id == user.id, User.quota_window_started_at <= window_floor)
        .values(scans_used=0, quota_window_started_at=now).execution_options(synchronize_session=False)
    )
    allowance = allowance_for(effective_tier(user))
    consumed = db.execute(
        update(User).where(User.id == user.id, User.scans_used < allowance).values(scans_used=User.scans_used + 1)
    )
    if consumed.rowcount != 1:
        raise HTTPException(429, "Your scan allowance for this 30-day period has been used.")
    active = db.scalar(select(func.count()).select_from(Assessment).where(
        Assessment.user_id == user.id, Assessment.status.in_(("pending", "processing"))
    ))
    if active >= 3:
        db.rollback()
        raise HTTPException(429, "You can have up to three active assessments at a time.")
    item = Assessment(user_id=user.id, source_type=kind, project_name=title[:160], source_reference=source, options=options or {}, archive=data)
    db.add(item)
    db.commit()
    return summary(item)


@router.get("/overview")
def overview(user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    values = dict(db.execute(select(Assessment.status, func.count()).where(Assessment.user_id == user.id).group_by(Assessment.status)).all())
    counts = {key: values.get(key, 0) for key in ("completed", "pending", "processing", "failed")}
    latest = db.scalars(select(Assessment).where(Assessment.user_id == user.id).order_by(Assessment.created_at.desc(), Assessment.id.desc()).limit(6))
    return {"total": sum(counts.values()), **counts, "recent": [summary(item) for item in latest]}


@router.get("/", include_in_schema=False)
@router.get("")
def list_assessments(
    offset: int = 0, limit: int = 25, status: Literal["completed", "pending", "processing", "failed"] | None = None,
    kind: Literal["zip", "github", "website", "phishing"] | None = None, search: str = "",
    user: User = Depends(resolve_user), db: Session = Depends(session_dependency),
):
    if not 0 <= offset <= 10000 or not 1 <= limit <= 50 or len(search) > 130:
        raise HTTPException(422, "Invalid filter or page size.")
    query = select(Assessment).where(Assessment.user_id == user.id)
    if status:
        query = query.where(Assessment.status == status)
    if kind:
        query = query.where(Assessment.source_type == kind)
    if search:
        query = query.where(or_(Assessment.project_name.icontains(search, autoescape=True), Assessment.source_reference.icontains(search, autoescape=True)))
    items = db.scalars(query.order_by(Assessment.created_at.desc(), Assessment.id.desc()).offset(offset).limit(limit + 1)).all()
    return {"items": [summary(row) for row in items[:limit]], "has_more": len(items) > limit}


async def bounded_body(request, max_size):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > max_size:
            raise HTTPException(413, "The request exceeds the allowed size.")
        body.extend(chunk)
    return bytes(body)


@router.post("/zip", status_code=202, openapi_extra={"requestBody": {"required": True, "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}}}})
async def submit_zip(request: Request, filename: str = "project.zip", user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    if request.headers.get("content-type", "").split(";", 1)[0] not in {"application/zip", "application/x-zip-compressed", "application/octet-stream"}:
        raise HTTPException(415, "Upload a ZIP archive as the request body.")
    if not filename.lower().endswith(".zip") or filename != PurePath(filename).name or "\\" in filename or len(filename) > 160 or any(ord(char) < 32 for char in filename):
        raise HTTPException(422, "Provide a valid .zip filename.")
    data = await bounded_body(request, MAX_ARCHIVE)
    if not data.startswith(b"PK\x03\x04"):
        raise HTTPException(422, "Upload a nonempty ZIP archive.")
    return await run_in_threadpool(enqueue, db, user, "zip", filename[:-4] or "ZIP project", filename, data=data)


@router.post("/github", status_code=202)
def submit_github(payload: URLInput, user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    owner, repository = github_reference(payload.url)
    return enqueue(db, user, "github", f"{owner}/{repository}", f"https://github.com/{owner}/{repository}")


@router.post("/website", status_code=202)
def submit_website(payload: WebsiteInput, user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    if not payload.authorized:
        raise HTTPException(422, "Confirm that you have permission to assess the website.")
    url = validate_target(payload.url)
    if "cookies" in payload.checks and effective_tier(user) != "pro":
        raise HTTPException(403, "Cookie attribute checks require the Pro plan.")
    return enqueue(db, user, "website", urlsplit(url).hostname, visible_url(url), {"checks": sorted(payload.checks), "analysis_url": url})


@router.post("/phishing", status_code=202)
def submit_phishing(payload: PhishingInput, user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    url, _, flags = parse_url(payload.url, allow_credentials=True)
    if len(url) > 8192:
        raise ScanError("The encoded URL is too long.")
    # The heuristic uses scheme, host, port and flags only. Never retain
    # private path/query values in history, and keep the full URL in queued
    # options only when a consented reputation check actually needs it.
    parts = urlsplit(url)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    lookup = payload.reputation and not flags.get("credentials")
    return enqueue(db, user, "phishing", parts.hostname, origin, {
        "flags": flags, "reputation": payload.reputation,
        "analysis_url": url if lookup else origin,
    })


@router.get("/phishing/shield/configuration")
def shield_phishing_configuration(request: Request, user: User = Depends(resolve_user)):
    if getattr(request.state, "shield_phishing_only", False):
        raise HTTPException(403, "Shield service assessment requires a DevGuard account session.")
    return {"configured": service_ready(), "mode": "origin_only"}


@router.post("/phishing/shield", status_code=202)
def submit_shield_phishing(payload: ShieldPhishingInput, request: Request,
                           user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    # A scoped Shield account connection cannot call back into Shield via DevGuard.
    if getattr(request.state, "shield_phishing_only", False):
        raise HTTPException(403, "Shield service assessment requires a DevGuard account session.")
    if payload.assessment_consent is not True:
        raise HTTPException(403, "Explicit consent to send the URL origin to Shield is required.")
    if not service_ready():
        raise HTTPException(503, "Shield service integration is not configured.")
    url, _, flags = parse_url(payload.url, allow_credentials=True)
    if len(url) > 8192:
        raise ScanError("The encoded URL is too long.")
    parts = urlsplit(url)
    origin, host = eligible_origin(urlunsplit((parts.scheme, parts.netloc, "", "", "")), flags["credentials"])
    # Only this new request opts into service dispatch. Existing jobs and clients
    # keep the local detector, including credential signals and full-URL lookups.
    return enqueue(db, user, "phishing", host, origin, {
        "engine": "shield_service_v1", "assessment_consent": True,
        "reputation_consent": payload.reputation_consent,
    })


def owned(db, user, assessment_id):
    item = db.scalar(select(Assessment).where(Assessment.id == str(assessment_id), Assessment.user_id == user.id))
    if item is None:
        raise HTTPException(404, "Assessment not found.")
    return item


@router.get("/{assessment_id}")
def get_assessment(assessment_id: UUID, request: Request, user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    item = owned(db, user, assessment_id)
    if getattr(request.state, "shield_phishing_only", False) and item.source_type != "phishing":
        raise HTTPException(404, "Assessment not found.")
    return summary(item, details=True)


@router.get("/{assessment_id}/pdf")
def get_pdf(assessment_id: UUID, user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    item = owned(db, user, assessment_id)
    if item.status != "completed" or not item.results:
        raise HTTPException(409, "The report becomes available after the assessment completes.")
    return Response(export_report(item), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="devguard-{item.id}.pdf"'})
