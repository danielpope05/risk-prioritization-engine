from pydantic import BaseModel
from typing import Optional, List, Any
from datetime import datetime


class RunOut(BaseModel):
    id: int
    created_at: datetime
    source_filename: Optional[str] = None

    class Config:
        from_attributes = True


class ScoredFindingOut(BaseModel):
    id: int
    finding_id: Optional[str] = None
    title: str
    category: Optional[str] = None
    asset: Optional[str] = None
    score_0_100: float
    tier: str
    confidence: Optional[float] = None
    recommendation: Optional[str] = None

    reason_codes: List[str] = []
    top_drivers: List[str] = []
    score_breakdown: Any = None

    run_id: int

    class Config:
        from_attributes = True
