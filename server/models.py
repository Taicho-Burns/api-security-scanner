"""Database tables (SQLAlchemy 2.0).

SQLite is the default so the project runs with no setup; set DATABASE_URL to a
PostgreSQL URL for a real deployment (docker-compose.yml does this).

Secrets are never stored in clear text: project tokens, agent keys and email
confirmation tokens are kept only as SHA-256 hashes, and passwords as salted
hashes (see security.py).
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import (Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint,
                        create_engine, inspect, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def utcnow() -> dt.datetime:
    """The current time in UTC, without time-zone info."""
    # Stored as naive UTC: SQLite drops time-zone info anyway, so we keep one
    # convention everywhere and add the "Z" back when sending JSON (see iso()).
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def iso(value: dt.datetime | None) -> str | None:
    """Serialise a stored UTC time so browsers know it is UTC ("...Z"), not local time."""
    return value.isoformat(timespec="seconds") + "Z" if value else None


class Base(DeclarativeBase):
    """Parent class of every table below (SQLAlchemy collects them through it)."""


class User(Base):
    """A person who logs in to the dashboard."""
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    email_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)   # login is refused until True
    confirm_token_hash: Mapped[str | None] = mapped_column(String(64), index=True)   # None once used
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class Project(Base):
    """One API being scanned. CI scanners authenticate with its token."""
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    repo: Mapped[str] = mapped_column(String(200), default="")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    token_prefix: Mapped[str] = mapped_column(String(16))   # shown in the UI to tell tokens apart
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class DomainClaim(Base):
    """A domain a project wants to scan in agent mode, and whether its owner
    has proved control of it with a DNS TXT record."""
    __tablename__ = "domain_claims"
    __table_args__ = (UniqueConstraint("project_id", "host"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    host: Mapped[str] = mapped_column(String(253))
    challenge: Mapped[str] = mapped_column(String(64))   # random; the owner publishes it in DNS
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime)
    last_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)

    @property
    def txt_value(self) -> str:
        """The exact text the owner must put in the domain's TXT record."""
        return f"apiscanner-verify={self.challenge}"


class AgentKey(Base):
    """A secret an agent uses to take jobs for one project. Can be revoked."""
    __tablename__ = "agent_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(80), default="agent")
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    key_prefix: Mapped[str] = mapped_column(String(16))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class ScanJob(Base):
    """A scan queued from the dashboard and picked up by an agent.
    Life cycle: queued -> running (an agent claimed it) -> done or failed."""
    __tablename__ = "scan_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    target: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(10), default="queued")
    agent_key_id: Mapped[int | None] = mapped_column(ForeignKey("agent_keys.id"))   # who claimed it
    error: Mapped[str] = mapped_column(String(500), default="")   # why it failed, shown on the dashboard
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime)


class ScanRun(Base):
    """The result of one scan, uploaded by the CI scanner or by an agent."""
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id"))
    mode: Mapped[str] = mapped_column(String(10))          # "ci" or "agent"
    target: Mapped[str] = mapped_column(String(500))
    commit: Mapped[str] = mapped_column(String(40), default="")
    branch: Mapped[str] = mapped_column(String(120), default="")
    high: Mapped[int] = mapped_column(Integer, default=0)
    medium: Mapped[int] = mapped_column(Integer, default=0)
    low: Mapped[int] = mapped_column(Integer, default=0)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    info: Mapped[int] = mapped_column(Integer, default=0)
    requests_sent: Mapped[int] = mapped_column(Integer, default=0)
    findings_json: Mapped[str] = mapped_column(Text, default="[]")   # the full findings list, as JSON
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)


class AuditLog(Base):
    """One security-relevant event (see audit.py). Rows are only ever added."""
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer, index=True)
    project_id: Mapped[int | None] = mapped_column(Integer, index=True)
    action: Mapped[str] = mapped_column(String(60))
    status: Mapped[str] = mapped_column(String(20), default="ok")
    target: Mapped[str] = mapped_column(String(500), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)


# Columns added after version 1.0. create_all() only creates missing TABLES,
# not missing columns, so a database made by an older version gets them here.
_ADDED_COLUMNS = {"scan_jobs": {"error": "VARCHAR(500) DEFAULT ''"}}


def _add_missing_columns(engine) -> None:
    """Upgrade an older database in place (works on SQLite and PostgreSQL)."""
    inspector = inspect(engine)
    for table, columns in _ADDED_COLUMNS.items():
        existing = {c["name"] for c in inspector.get_columns(table)}
        for name, ddl in columns.items():
            if name not in existing:
                # Names come from the constant above, never from user input.
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def make_session_factory(database_url: str):
    """Connect to the database, create/upgrade the tables, and return a
    factory that opens one session (unit of work) per request."""
    # SQLite connections are used from several request threads by Flask's dev
    # server, so the same-thread safety check has to be relaxed.
    kwargs = {"connect_args": {"check_same_thread": False}} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, **kwargs)
    Base.metadata.create_all(engine)
    _add_missing_columns(engine)
    # expire_on_commit=False: objects stay readable after commit (we often
    # commit and then build the JSON reply from the same object).
    return sessionmaker(bind=engine, expire_on_commit=False)
