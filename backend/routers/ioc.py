from dotenv import load_dotenv
load_dotenv()
import os
import re
import base64
import json
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text
from ..core.database import get_db

router = APIRouter(prefix="/ioc", tags=["IOC Analysis"])

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")
GROQ_KEY = os.getenv("GROQ_KEY", "")
OTX_KEY = os.getenv("OTX_KEY", "")
VT_KEY = os.getenv("VT_KEY", "")

class IOCRequest(BaseModel):
    value: str
    type: Optional[str] = "auto"

def detect_type(value):
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", value):
        return "ip"
    elif re.match(r"^[a-fA-F0-9]{32,64}$", value):
        return "hash"
    elif re.match(r"^https?://", value):
        return "url"
    return "domain"

async def check_abuseipdb(ip):
    try:
        async with httpx.AsyncClient(verify=False) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"}, timeout=15)
            if r.status_code == 200:
                d = r.json()["data"]
                return {"source": "AbuseIPDB", "abuse_score": d.get("abuseConfidenceScore", 0),
                        "total_reports": d.get("totalReports", 0), "country": d.get("countryCode", "?"),
                        "isp": d.get("isp", "?")}
            return {"source": "AbuseIPDB", "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"source": "AbuseIPDB", "error": str(e)}

async def check_otx(ioc, ioc_type):
    try:
        if ioc_type == "ip":
            ep = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc}/general"
        elif ioc_type == "domain":
            ep = f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc}/general"
        elif ioc_type == "url":
            ep = f"https://otx.alienvault.com/api/v1/indicators/url/{ioc}/general"
        else:
            ep = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc}/general"
        async with httpx.AsyncClient(verify=False) as c:
            r = await c.get(ep, headers={"X-OTX-API-KEY": OTX_KEY}, timeout=15)
            if r.status_code == 200:
                d = r.json()
                pulses = d.get("pulse_info", {}).get("count", 0)
                return {"source": "AlienVault OTX", "pulse_count": pulses, "threat_score": min(pulses*5, 100)}
            return {"source": "OTX", "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"source": "OTX", "error": str(e)}

async def check_virustotal(ioc, ioc_type):
    try:
        if ioc_type == "ip":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
        elif ioc_type == "domain":
            url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
        elif ioc_type == "hash":
            url = f"https://www.virustotal.com/api/v3/files/{ioc}"
        else:
            uid = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{uid}"
        async with httpx.AsyncClient(verify=False) as c:
            r = await c.get(url, headers={"x-apikey": VT_KEY}, timeout=15)
            if r.status_code == 200:
                stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = stats.get("malicious", 0)
                total = sum(stats.values()) if stats else 0
                return {"source": "VirusTotal", "malicious": mal, "total_engines": total, "detection_rate": f"{mal}/{total}"}
            return {"source": "VirusTotal", "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}

async def groq_analysis(ioc, ioc_type, sources):
    try:
        prompt = f"Cybersecurity expert. Analyze IOC: {ioc} Type: {ioc_type} Data: {sources}. Respond in 4 lines: THREAT: RISK: ACTION: VERDICT:"
        async with httpx.AsyncClient() as c:
            r = await c.post("https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"},
                json={"model": "llama-3.1-8b-instant", "messages": [{"role": "user", "content": prompt}], "max_tokens": 200},
                timeout=15)
            if r.status_code == 200:
                return r.json()["choices"][0]["message"]["content"]
    except Exception as e:
        return f"AI error: {e}"

def calculate_risk(sources):
    score = 0.0
    ab = sources.get("abuseipdb")
    if ab and not ab.get("error"):
        score += ab.get("abuse_score", 0) * 0.4
        if ab.get("total_reports", 0) > 100: score += 15
        elif ab.get("total_reports", 0) > 10: score += 8
    ot = sources.get("otx")
    if ot and not ot.get("error"):
        score += min(ot.get("pulse_count", 0) * 3, 25)
    vt = sources.get("virustotal")
    if vt and not vt.get("error"):
        score += min(vt.get("malicious", 0) * 2, 30)
    score = min(round(score, 1), 100.0)
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return score, level

@router.post("/analyze")
async def analyze_ioc(request: IOCRequest, db: AsyncSession = Depends(get_db)):
    ioc_type = detect_type(request.value) if request.type == "auto" else request.type
    sources = {}
    if ioc_type == "ip":
        sources["abuseipdb"] = await check_abuseipdb(request.value)
    sources["otx"] = await check_otx(request.value, ioc_type)
    sources["virustotal"] = await check_virustotal(request.value, ioc_type)
    risk_score, risk_level = calculate_risk(sources)
    ai_analysis = await groq_analysis(request.value, ioc_type, sources)
    try:
        await db.execute(
            text("INSERT INTO iocs (value, type, risk_score, risk_level, sources, ai_analysis, created_at) VALUES (:value, :type, :risk_score, :risk_level, cast(:sources as json), :ai_analysis, NOW()) ON CONFLICT (value) DO UPDATE SET risk_score=:risk_score, risk_level=:risk_level, sources=cast(:sources as json), ai_analysis=:ai_analysis"),
            {"value": request.value, "type": ioc_type, "risk_score": risk_score,
             "risk_level": risk_level, "sources": json.dumps(sources), "ai_analysis": ai_analysis}
        )
        await db.commit()
    except Exception as e:
        print(f"DB error: {e}")
    # MITRE ATT&CK Mapping
    mitre_techniques = []
    try:
        isp = sources.get("abuseipdb", {}).get("isp", "") if sources.get("abuseipdb") else ""
        pulse_count = sources.get("otx", {}).get("pulse_count", 0) if sources.get("otx") else 0
        from .mitre import get_techniques_for_ioc
        mitre_techniques = get_techniques_for_ioc(ioc_type, risk_level, isp, pulse_count)
    except Exception as e:
        print(f"MITRE error: {e}")

    return {"ioc": request.value, "type": ioc_type, "risk_score": risk_score,
            "risk_level": risk_level, "ai_analysis": ai_analysis, "sources": sources,
            "mitre_techniques": mitre_techniques}

@router.get("/history")
async def get_history(db: AsyncSession = Depends(get_db)):
    try:
        result = await db.execute(text("SELECT value, type, risk_score, risk_level, created_at FROM iocs ORDER BY created_at DESC LIMIT 20"))
        rows = result.fetchall()
        return {"iocs": [{"ioc": r.value, "type": r.type, "risk_score": r.risk_score,
                          "risk_level": r.risk_level, "created_at": str(r.created_at)} for r in rows]}
    except Exception as e:
        return {"iocs": [], "error": str(e)}
