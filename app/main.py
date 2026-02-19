from fastapi import FastAPI, UploadFile, File, Depends, HTTPException
import os
import tempfile
import json

from sqlalchemy.orm import Session

from .pipeline import run_pipeline
from .exporters import write_csv

from .db import SessionLocal, engine, Base
from . import models, schemas

# Create tables on startup
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Risk-Driven Threat Prioritization Engine (SQLite)")

# In-memory storage of latest run (for /stats and /top10)
LATEST_RESULTS = []


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/")
def root():
    return {"status": "ok", "message": "Risk engine running (SQLite)"}


@app.post("/rank")
async def rank_findings(file: UploadFile = File(...), db: Session = Depends(get_db)):
    # Save uploaded JSON temporarily
    content = await file.read()
    with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as tmp:
        tmp.write(content)
        tmp_path = tmp.name

    results = run_pipeline(tmp_path)
    os.unlink(tmp_path)

    # Update in-memory latest
    global LATEST_RESULTS
    LATEST_RESULTS = results

    # Create a Run record
    run = models.Run(source_filename=file.filename)
    db.add(run)
    db.commit()
    db.refresh(run)

    # Save findings from this run
    for r in results:
        row = models.ScoredFinding(
            finding_id=r.get("ID"),
            title=r.get("Title", ""),
            category=r.get("Category"),
            asset=r.get("Asset"),
            score_0_100=float(r.get("Score (0-100)", 0)),
            tier=r.get("Tier", "Low"),
            confidence=float(r.get("Confidence", 1.0)) if r.get("Confidence") is not None else None,
            recommendation=r.get("Recommendation"),
            reason_codes_json=json.dumps(r.get("Reason Codes", [])),
            top_drivers_json=json.dumps(r.get("Top Drivers", [])),
            score_breakdown_json=json.dumps(r.get("Score Breakdown", {})),
            run_id=run.id
        )
        db.add(row)

    db.commit()

    # CSV-friendly export (no nested dicts/lists)
    csv_rows = []
    for r in results:
        csv_rows.append({
            "ID": r["ID"],
            "Title": r["Title"],
            "Category": r["Category"],
            "Asset": r["Asset"],
            "Score (0-100)": r["Score (0-100)"],
            "Tier": r["Tier"],
            "Recommendation": r["Recommendation"],
            "Confidence": r["Confidence"],
            "Reason Codes": "; ".join(r.get("Reason Codes", [])),
            "Top Drivers": "; ".join(r.get("Top Drivers", [])),
        })

    out_csv = write_csv(csv_rows, "risk_report.csv")

    return {"run_id": run.id, "count": len(results), "results": results, "csv_written": out_csv}


@app.get("/top10")
def top10():
    if not LATEST_RESULTS:
        return {"message": "No ranking run yet. Use /rank first."}
    return {"top10": LATEST_RESULTS[:10]}


@app.get("/stats")
def stats():
    if not LATEST_RESULTS:
        return {"message": "No ranking run yet. Use /rank first."}

    tier_counts = {}
    total_score = 0.0

    for r in LATEST_RESULTS:
        tier = r["Tier"]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        total_score += float(r["Score (0-100)"])

    avg_score = round(total_score / len(LATEST_RESULTS), 2)

    highest = max(LATEST_RESULTS, key=lambda x: float(x["Score (0-100)"]))
    lowest = min(LATEST_RESULTS, key=lambda x: float(x["Score (0-100)"]))

    return {
        "total_findings": len(LATEST_RESULTS),
        "average_score": avg_score,
        "tier_distribution": tier_counts,
        "highest_risk": {"ID": highest["ID"], "Score": highest["Score (0-100)"], "Tier": highest["Tier"]},
        "lowest_risk": {"ID": lowest["ID"], "Score": lowest["Score (0-100)"], "Tier": lowest["Tier"]}
    }


@app.get("/runs", response_model=list[schemas.RunOut])
def list_runs(db: Session = Depends(get_db)):
    return db.query(models.Run).order_by(models.Run.created_at.desc()).all()


@app.get("/runs/{run_id}", response_model=list[schemas.ScoredFindingOut])
def run_results(run_id: int, db: Session = Depends(get_db)):
    run = db.query(models.Run).filter(models.Run.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")

    rows = (
        db.query(models.ScoredFinding)
        .filter(models.ScoredFinding.run_id == run_id)
        .order_by(models.ScoredFinding.score_0_100.desc())
        .all()
    )

    out = []
    for row in rows:
        out.append(schemas.ScoredFindingOut(
            id=row.id,
            finding_id=row.finding_id,
            title=row.title,
            category=row.category,
            asset=row.asset,
            score_0_100=row.score_0_100,
            tier=row.tier,
            confidence=row.confidence,
            recommendation=row.recommendation,
            reason_codes=json.loads(row.reason_codes_json or "[]"),
            top_drivers=json.loads(row.top_drivers_json or "[]"),
            score_breakdown=json.loads(row.score_breakdown_json or "{}"),
            run_id=row.run_id
        ))
    return out


@app.get("/findings", response_model=list[schemas.ScoredFindingOut])
def all_findings(db: Session = Depends(get_db)):
    rows = db.query(models.ScoredFinding).order_by(models.ScoredFinding.score_0_100.desc()).all()

    out = []
    for row in rows:
        out.append(schemas.ScoredFindingOut(
            id=row.id,
            finding_id=row.finding_id,
            title=row.title,
            category=row.category,
            asset=row.asset,
            score_0_100=row.score_0_100,
            tier=row.tier,
            confidence=row.confidence,
            recommendation=row.recommendation,
            reason_codes=json.loads(row.reason_codes_json or "[]"),
            top_drivers=json.loads(row.top_drivers_json or "[]"),
            score_breakdown=json.loads(row.score_breakdown_json or "{}"),
            run_id=row.run_id
        ))
    return out



