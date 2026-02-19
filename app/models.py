from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime

from .db import Base


class Run(Base):
    __tablename__ = "runs"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    source_filename = Column(String, nullable=True)

    findings = relationship(
        "ScoredFinding",
        back_populates="run",
        cascade="all, delete-orphan"
    )


class ScoredFinding(Base):
    __tablename__ = "scored_findings"

    id = Column(Integer, primary_key=True, index=True)

    # ID from input JSON (like "F-001")
    finding_id = Column(String, nullable=True)

    title = Column(String, nullable=False)
    category = Column(String, nullable=True)
    asset = Column(String, nullable=True)

    score_0_100 = Column(Float, nullable=False)
    tier = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)

    recommendation = Column(String, nullable=True)

    # explainability stored as JSON strings
    reason_codes_json = Column(Text, nullable=True)
    top_drivers_json = Column(Text, nullable=True)
    score_breakdown_json = Column(Text, nullable=True)

    run_id = Column(Integer, ForeignKey("runs.id"), nullable=False)
    run = relationship("Run", back_populates="findings")

