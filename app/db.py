from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, LargeBinary, String, create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from .config import DATABASE_URL


def utc_now():
    return datetime.now(timezone.utc)


def utc(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def identifier():
    return str(uuid4())


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="ck_user_role"),
        CheckConstraint("subscription_tier IN ('free', 'pro')", name="ck_user_tier"),
        CheckConstraint("scans_used >= 0", name="ck_user_usage"),
        CheckConstraint("auth_version >= 0", name="ck_user_auth_version"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    name: Mapped[str] = mapped_column(String(80))
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    auth_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    role: Mapped[str] = mapped_column(String(10), default="user")
    subscription_tier: Mapped[str] = mapped_column(String(10), default="free")
    scans_used: Mapped[int] = mapped_column(Integer, default=0)
    quota_window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    stripe_customer: Mapped[str | None] = mapped_column(String(100), unique=True)
    pro_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint("source_type IN ('zip','github','website','phishing')", name="ck_assessment_type"),
        CheckConstraint("status IN ('pending','processing','completed','failed')", name="ck_assessment_status"),
        CheckConstraint("progress BETWEEN 0 AND 100", name="ck_assessment_progress"),
        Index("ix_assessment_user_created", "user_id", "created_at"),
        Index("ix_assessment_queue", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    source_type: Mapped[str] = mapped_column(String(10))
    project_name: Mapped[str] = mapped_column(String(160))
    source_reference: Mapped[str] = mapped_column(String(2048))
    status: Mapped[str] = mapped_column(String(12), default="pending")
    progress: Mapped[int] = mapped_column(default=0)
    options: Mapped[dict] = mapped_column(JSON().with_variant(JSONB, "postgresql"), default=dict)
    archive: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    results: Mapped[dict | None] = mapped_column(JSON().with_variant(JSONB, "postgresql"), deferred=True)
    error_message: Mapped[str | None] = mapped_column(String(255))
    claim: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


connection_options = {}
if DATABASE_URL.startswith("postgresql"):
    connection_options = {"connect_args": {"connect_timeout": 10}, "pool_timeout": 10}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, hide_parameters=True, **connection_options)
if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def enable_constraints(connection, _):
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")


Session = sessionmaker(bind=engine, expire_on_commit=False)


def session_dependency():
    with Session() as session:
        yield session


def effective_tier(user):
    if user.subscription_tier == "pro" and user.pro_until and utc(user.pro_until) > utc_now():
        return "pro"
    return "free"
