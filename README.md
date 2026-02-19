# Risk-Driven Cyber Threat Prioritization Engine

A FastAPI-based service that ingests security findings, calculates an explainable risk score (0–100), prioritizes threats, and stores historical runs in a SQLite database.

This project demonstrates backend engineering, risk modeling, API design, and data persistence in a cybersecurity context.

---

## Overview

Security teams often receive large volumes of vulnerability findings. This engine:

- Normalizes technical and business risk signals
- Calculates a weighted Likelihood × Impact risk score
- Applies contextual modifiers (exposure, controls, detection gaps)
- Generates explainability data (reason codes + top drivers)
- Ranks findings from highest to lowest risk
- Stores historical runs in a relational database

---

## Features

- Weighted risk scoring model
- Business context modifiers
- Explainability (reason codes, top drivers, full breakdown)
- CSV export (`risk_report.csv`)
- SQLite database persistence (`risk_engine.db`)
- Historical run tracking
- Analytics endpoints
- Unit tested scoring logic

---

## Tech Stack

- Python 3.11
- FastAPI
- SQLAlchemy
- SQLite
- Pytest

---

## Project Structure

risk-prioritization-engine/

- app/
  - main.py          (API endpoints)
  - scoring.py       (Risk scoring logic)
  - pipeline.py      (Ranking pipeline)
  - models.py        (Database models)
  - schemas.py       (API schemas)
  - db.py            (Database configuration)
  - exporters.py     (CSV export logic)

- data/
  - sample_findings.json

- tests/
  - test_scoring.py

- requirements.txt
- risk_engine.db
- risk_report.csv
- README.md

---

## How To Run Locally

### 1) Create Virtual Environment

Windows (PowerShell):

    python -m venv venv
    .\venv\Scripts\Activate.ps1

Mac/Linux:

    python3 -m venv venv
    source venv/bin/activate

---

### 2) Install Dependencies

    pip install -r requirements.txt

---

### 3) Start the API Server

    uvicorn app.main:app --reload

Open in browser:

    http://127.0.0.1:8000/docs

---

## API Endpoints

POST /rank  
Upload JSON findings → returns ranked results + saves to database

GET /runs  
List historical ranking runs

GET /runs/{run_id}  
Retrieve stored findings for a specific run

GET /findings  
Retrieve all stored findings across runs

GET /stats  
Analytics summary for the latest run

GET /top10  
Top 10 highest-risk findings from the latest run

---

## Risk Scoring Model

Risk Score (0–100) is derived from:

Likelihood × Impact × Contextual Modifiers

Likelihood signals:
- CVSS score
- Exploit availability
- Internet exposure
- Observed malicious activity

Impact signals:
- Asset criticality
- Data sensitivity

Modifiers:
- External exposure
- Control coverage
- Detection gaps
- Confidence factor

Each finding includes:
- Reason codes
- Top contributing drivers
- Full scoring breakdown

---

## Database

The engine automatically creates:

    risk_engine.db

Tables:
- runs
- scored_findings

Each ranking execution is stored for historical analysis.

---

## Running Tests

    pytest -q

---

## Example Input

See:

    data/sample_findings.json

---

## Future Improvements

- PostgreSQL support
- Authentication / API key protection
- Filtering endpoints
- Risk trend analysis over time
- Dashboard UI

---

This project demonstrates backend system design, risk modeling, API development, and persistent storage in a cybersecurity context.
