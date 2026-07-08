from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime

router = APIRouter(prefix="/cases", tags=["Case Management"])

# In-memory storage
cases_db = []
case_counter = 1

class CaseCreate(BaseModel):
    title: str
    description: Optional[str] = ""
    severity: Optional[str] = "medium"
    iocs: Optional[List[str]] = []

class CaseNote(BaseModel):
    note: str

@router.post("/")
async def create_case(case: CaseCreate):
    global case_counter
    new_case = {
        "id": case_counter,
        "title": case.title,
        "description": case.description,
        "severity": case.severity,
        "status": "open",
        "iocs": case.iocs,
        "notes": [],
        "created_at": datetime.utcnow().isoformat()
    }
    cases_db.append(new_case)
    case_counter += 1
    return new_case

@router.get("/")
async def get_cases():
    return {"total": len(cases_db), "cases": cases_db}

@router.get("/{case_id}")
async def get_case(case_id: int):
    for case in cases_db:
        if case["id"] == case_id:
            return case
    return {"error": "Case not found"}

@router.put("/{case_id}/status")
async def update_status(case_id: int, status: str):
    for case in cases_db:
        if case["id"] == case_id:
            case["status"] = status
            return case
    return {"error": "Case not found"}

@router.post("/{case_id}/notes")
async def add_note(case_id: int, note: CaseNote):
    for case in cases_db:
        if case["id"] == case_id:
            case["notes"].append({
                "note": note.note,
                "timestamp": datetime.utcnow().isoformat()
            })
            return case
    return {"error": "Case not found"}
