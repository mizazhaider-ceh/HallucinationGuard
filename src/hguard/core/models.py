"""SQLAlchemy models: claims, evidence, verdicts, checks, sources, attempts.

The store is relational because the domain is well structured, but it projects
to a node/edge graph for the explorer. Every claim traces to the source that
made it, the evidence behind it, the verdict that graded it, and the testing
attempts that cover it.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer,
                        String, Text, UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Source(Base):
    """A claimant: an AI agent, a tool, a human reviewer, or an import."""
    __tablename__ = "sources"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_source"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32), default="agent")  # agent|tool|human|import
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Claim(Base):
    __tablename__ = "claims"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint", name="uq_claim"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(40), default="generic")
    subject: Mapped[str] = mapped_column(String(500))          # what it is about
    assertion: Mapped[str] = mapped_column(Text)              # the claim text
    vuln_class: Mapped[str] = mapped_column(String(80), default="")
    source_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("sources.id"))
    external_ref: Mapped[str] = mapped_column(String(500), default="")
    target_url: Mapped[str] = mapped_column(String(1000), default="")
    method: Mapped[str] = mapped_column(String(10), default="")
    confidence_claimed: Mapped[float] = mapped_column(Float, default=0.5)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    evidence: Mapped[list["Evidence"]] = relationship(back_populates="claim",
                                                      cascade="all, delete-orphan")
    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="claim",
                                                     cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), index=True)
    claim_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("claims.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40), default="assertion")
    content: Mapped[dict] = mapped_column(JSON, default=dict)  # the artifact
    sha256: Mapped[str] = mapped_column(String(64), default="")
    replayable: Mapped[bool] = mapped_column(Boolean, default=False)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    claim: Mapped["Claim"] = relationship(back_populates="evidence")


class Verdict(Base):
    __tablename__ = "verdicts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), index=True)
    claim_id: Mapped[str] = mapped_column(String(32), ForeignKey("claims.id"), index=True)
    grade: Mapped[str] = mapped_column(String(32))
    support_score: Mapped[float] = mapped_column(Float, default=0.0)
    method: Mapped[str] = mapped_column(String(40), default="panel")
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    is_latest: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    claim: Mapped["Claim"] = relationship(back_populates="verdicts")
    checks: Mapped[list["Check"]] = relationship(back_populates="verdict",
                                                 cascade="all, delete-orphan")


class Check(Base):
    """One signal that fed a verdict."""
    __tablename__ = "checks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    verdict_id: Mapped[str] = mapped_column(String(32), ForeignKey("verdicts.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(40))
    score: Mapped[float] = mapped_column(Float, default=0.0)
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str] = mapped_column(Text, default="")

    verdict: Mapped["Verdict"] = relationship(back_populates="checks")


class Attempt(Base):
    """A testing attempt against one technique, for coverage enforcement.

    Coverage is computed per (subject, vuln_class): an agent cannot conclude
    'done' while required techniques have no attempt recorded. Every agent and
    subagent reads and writes the same Attempt rows, so coverage is shared.
    """
    __tablename__ = "attempts"
    __table_args__ = (UniqueConstraint("project_id", "subject", "technique_id",
                                       name="uq_attempt"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), index=True)
    subject: Mapped[str] = mapped_column(String(500), index=True)
    vuln_class: Mapped[str] = mapped_column(String(80), index=True)
    technique_id: Mapped[str] = mapped_column(String(120))
    tier: Mapped[str] = mapped_column(String(24), default="basic", index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending")
    agent: Mapped[str] = mapped_column(String(120), default="")
    payload: Mapped[str] = mapped_column(Text, default="")
    evidence_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("evidence.id"))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


# attempt status values and which ones count as "covered"
ATTEMPT_STATES = ["pending", "tested", "bypassed", "vulnerable", "not_applicable", "skipped"]
COVERED_STATES = {"tested", "bypassed", "vulnerable", "not_applicable"}
