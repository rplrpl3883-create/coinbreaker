"""COINBREAKER backend — SQLAlchemy models (SQLite locally, PostgreSQL-compatible).

No PostgreSQL-specific column types are used, so the same models run on
PostgreSQL via COINBREAKER_DATABASE_URL.
"""
from datetime import datetime, timezone
from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey, Integer,
                        String, Text)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def _now():
    return datetime.now(timezone.utc)


class Scope(Base):
    __tablename__ = "scopes"
    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    owner_attestation = Column(Boolean, nullable=False, default=False)
    allowed_hosts = Column(Text, nullable=False, default="[]")  # JSON list
    allowed_ips = Column(Text, nullable=False, default="[]")    # JSON list
    created_at = Column(DateTime, default=_now, nullable=False)
    assessments = relationship("Assessment", back_populates="scope")


class Assessment(Base):
    __tablename__ = "assessments"
    id = Column(String, primary_key=True)
    scope_id = Column(String, ForeignKey("scopes.id"), nullable=False)
    target_type = Column(String, nullable=False)  # apk | api
    target_ref = Column(String, nullable=False)   # APK filename or base URL
    status = Column(String, default="created", nullable=False)
    # created | analyzing | testing | completed | stopped | failed
    progress = Column(Integer, default=0, nullable=False)
    summary = Column(Text, default="{}")  # JSON summary
    stop_requested = Column(Boolean, default=False, nullable=False)
    timeout_seconds = Column(Integer, default=300, nullable=False)
    created_at = Column(DateTime, default=_now, nullable=False)
    updated_at = Column(DateTime, default=_now, onupdate=_now, nullable=False)
    scope = relationship("Scope", back_populates="assessments")
    findings = relationship("Finding", back_populates="assessment",
                            cascade="all, delete-orphan")
    test_results = relationship("TestResult", back_populates="assessment",
                                cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String, ForeignKey("assessments.id"), nullable=False)
    rule_id = Column(String, nullable=False)
    name = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    cvss = Column(Float, default=0.0, nullable=False)
    owasp = Column(String, default="", nullable=False)
    file = Column(String, default="", nullable=False)
    location = Column(String, default="", nullable=False)
    evidence = Column(Text, default="", nullable=False)  # redacted only
    explanation = Column(Text, default="", nullable=False)
    status = Column(String, default="Theoretical", nullable=False)
    # Theoretical until a controlled proof-of-exploit reproduces it.
    assessment = relationship("Assessment", back_populates="findings")


class TestResult(Base):
    __tablename__ = "test_results"
    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String, ForeignKey("assessments.id"), nullable=False)
    module = Column(String, nullable=False)
    name = Column(String, nullable=False)
    status = Column(String, nullable=False)  # Confirmed | Theoretical | Not found | Error
    reproducible = Column(Boolean, default=False, nullable=False)
    request = Column(Text, default="{}", nullable=False)   # JSON, tokens redacted
    response = Column(Text, default="{}", nullable=False)  # JSON excerpt
    reasoning = Column(Text, default="", nullable=False)
    created_at = Column(DateTime, default=_now, nullable=False)
    assessment = relationship("Assessment", back_populates="test_results")


class ReconEndpoint(Base):
    __tablename__ = "recon_endpoints"
    id = Column(Integer, primary_key=True, autoincrement=True)
    assessment_id = Column(String, ForeignKey("assessments.id"), nullable=True)
    method = Column(String, nullable=False)
    path = Column(String, nullable=False)
    parameters = Column(Text, default="[]", nullable=False)  # JSON list
    summary = Column(String, default="", nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True, autoincrement=True)
    actor = Column(String, default="api", nullable=False)
    action = Column(String, nullable=False)
    target = Column(String, default="", nullable=False)
    detail = Column(Text, default="", nullable=False)
    created_at = Column(DateTime, default=_now, nullable=False)
