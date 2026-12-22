from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, LargeBinary, String, UniqueConstraint, create_engine, event, func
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
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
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


class BillingSubscription(Base):
    __tablename__ = "billing_subscriptions"
    __table_args__ = (
        CheckConstraint("length(provider) > 0 AND length(environment) > 0", name="ck_billing_subscription_provider"),
        CheckConstraint("term IN ('monthly', 'yearly')", name="ck_billing_subscription_term"),
        CheckConstraint("unit_amount > 0", name="ck_billing_subscription_amount"),
        CheckConstraint("currency IN ('USD', 'PKR')", name="ck_billing_subscription_currency"),
        CheckConstraint("status IN ('pending', 'active', 'payment_failed', 'cancelled', 'paused', 'unpaid', 'ended')", name="ck_billing_subscription_status"),
        CheckConstraint("last_event_created_ns >= 0", name="ck_billing_subscription_event_time"),
        UniqueConstraint("provider", "environment", "provider_subscription_id", name="uq_billing_subscription_provider_id"),
        Index("ix_billing_subscription_user_created", "user_id", "created_at"),
    )

    # The opaque ID is persisted before redirect and is the provider's merchant reference.
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    provider: Mapped[str] = mapped_column(String(16))
    environment: Mapped[str] = mapped_column(String(16))
    provider_subscription_id: Mapped[str | None] = mapped_column(String(128))
    plan_id: Mapped[str] = mapped_column(String(128))
    term: Mapped[str] = mapped_column(String(10))
    unit_amount: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3))
    status: Mapped[str] = mapped_column(String(24), default="pending", server_default="pending")
    paid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_event_created_ns: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    last_event_id: Mapped[str | None] = mapped_column(String(128))
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, server_default=func.now(), onupdate=utc_now)


class BillingEvent(Base):
    __tablename__ = "billing_events"
    __table_args__ = (
        CheckConstraint("length(provider) > 0 AND length(environment) > 0", name="ck_billing_event_provider"),
        CheckConstraint("event_created_ns >= 0", name="ck_billing_event_time"),
        CheckConstraint("length(payload_sha256) = 64", name="ck_billing_event_digest"),
        CheckConstraint("(period_start IS NULL AND period_end IS NULL) OR (period_start IS NOT NULL AND period_end IS NOT NULL AND period_end > period_start)", name="ck_billing_event_period"),
        UniqueConstraint("provider", "environment", "event_id", name="uq_billing_event_provider_id"),
        UniqueConstraint("provider", "environment", "transaction_id", name="uq_billing_event_transaction_id"),
        Index("ix_billing_event_subscription_created", "subscription_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    provider: Mapped[str] = mapped_column(String(16))
    environment: Mapped[str] = mapped_column(String(16))
    event_id: Mapped[str] = mapped_column(String(128))
    event_type: Mapped[str] = mapped_column(String(64))
    subscription_id: Mapped[str] = mapped_column(ForeignKey("billing_subscriptions.id", ondelete="CASCADE"))
    # Only successful-payment events claim a transaction ID; a failed attempt may later succeed.
    transaction_id: Mapped[str | None] = mapped_column(String(128))
    event_created_ns: Mapped[int] = mapped_column(BigInteger)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    period_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    period_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, server_default=func.now())


class PasswordRecovery(Base):
    __tablename__ = "password_recovery"
    __table_args__ = (
        CheckConstraint("length(token_sha256) = 64", name="ck_recovery_digest"),
        CheckConstraint("auth_version >= 0", name="ck_recovery_auth_version"),
        CheckConstraint("expires_at > requested_at", name="ck_recovery_expiry"),
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    auth_version: Mapped[int] = mapped_column(Integer)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AccountClosureRequest(Base):
    __tablename__ = "account_closure_requests"
    __table_args__ = (
        CheckConstraint("status IN ('pending','withdrawn','in_review','resolved')", name="ck_closure_status"),
        CheckConstraint("updated_at >= requested_at", name="ck_closure_update"),
        Index("ix_closure_status_requested", "status", "requested_at"),
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(12), default="pending", server_default="pending")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EmailVerification(Base):
    __tablename__ = "email_verification"
    __table_args__ = (
        CheckConstraint("length(token_sha256) = 64", name="ck_verify_digest"),
        CheckConstraint("auth_version >= 0", name="ck_verify_version"),
        CheckConstraint("expires_at > requested_at", name="ck_verify_expiry"),
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    auth_version: Mapped[int] = mapped_column(Integer)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AccountMfa(Base):
    __tablename__ = "account_mfa"
    __table_args__ = (
        CheckConstraint("enrollment_version >= 0 AND last_step >= -1 AND failed_attempts >= 0", name="ck_mfa_counters"),
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    encrypted_secret: Mapped[str] = mapped_column(String(512))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    enrollment_version: Mapped[int] = mapped_column(Integer)
    enrollment_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_step: Mapped[int] = mapped_column(BigInteger, default=-1)
    backup_digests: Mapped[list] = mapped_column(JSON, default=list)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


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
