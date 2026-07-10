from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK"])

# MITRE ATT&CK Mapping Database
MITRE_MAPPING = {
    "bruteforce": {
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access",
        "mitigations": ["M1036 - Account Use Policies", "M1032 - Multi-factor Authentication"],
        "url": "https://attack.mitre.org/techniques/T1110/"
    },
    "portscan": {
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts",
        "mitigations": ["M1030 - Network Segmentation", "M1031 - Network Intrusion Prevention"],
        "url": "https://attack.mitre.org/techniques/T1046/"
    },
    "c2": {
        "technique_id": "T1071",
        "technique": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols",
        "mitigations": ["M1031 - Network Intrusion Prevention", "M1037 - Filter Network Traffic"],
        "url": "https://attack.mitre.org/techniques/T1071/"
    },
    "tor": {
        "technique_id": "T1090",
        "technique": "Proxy",
        "tactic": "Command and Control",
        "description": "Adversaries may use a connection proxy to direct network traffic",
        "mitigations": ["M1037 - Filter Network Traffic", "M1031 - Network Intrusion Prevention"],
        "url": "https://attack.mitre.org/techniques/T1090/"
    },
    "malware": {
        "technique_id": "T1204",
        "technique": "User Execution",
        "tactic": "Execution",
        "description": "An adversary may rely upon specific actions by a user in order to gain execution",
        "mitigations": ["M1038 - Execution Prevention", "M1017 - User Training"],
        "url": "https://attack.mitre.org/techniques/T1204/"
    },
    "phishing": {
        "technique_id": "T1566",
        "technique": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries may send phishing messages to gain access to victim systems",
        "mitigations": ["M1049 - Antivirus/Antimalware", "M1031 - Network Intrusion Prevention"],
        "url": "https://attack.mitre.org/techniques/T1566/"
    },
    "ddos": {
        "technique_id": "T1498",
        "technique": "Network Denial of Service",
        "tactic": "Impact",
        "description": "Adversaries may perform Network DoS attacks to degrade availability",
        "mitigations": ["M1037 - Filter Network Traffic"],
        "url": "https://attack.mitre.org/techniques/T1498/"
    },
    "exfiltration": {
        "technique_id": "T1041",
        "technique": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries may steal data by exfiltrating it over an existing C2 channel",
        "mitigations": ["M1031 - Network Intrusion Prevention", "M1037 - Filter Network Traffic"],
        "url": "https://attack.mitre.org/techniques/T1041/"
    }
}

def get_techniques_for_ioc(ioc_type: str, risk_level: str, isp: str = "", pulse_count: int = 0) -> list:
    techniques = []
    isp_lower = (isp or "").lower()
    
    if "tor" in isp_lower or "exit" in isp_lower:
        techniques.append(MITRE_MAPPING["tor"])
        techniques.append(MITRE_MAPPING["c2"])
    
    if pulse_count > 10:
        techniques.append(MITRE_MAPPING["malware"])
    
    if ioc_type == "ip" and risk_level in ["high", "critical"]:
        if "bruteforce" not in [t["technique_id"] for t in techniques]:
            techniques.append(MITRE_MAPPING["bruteforce"])
    
    if ioc_type == "url":
        techniques.append(MITRE_MAPPING["phishing"])
    
    if risk_level == "critical" and not techniques:
        techniques.append(MITRE_MAPPING["c2"])
    
    return techniques

class MitreRequest(BaseModel):
    ioc: str
    ioc_type: str
    risk_level: str
    isp: Optional[str] = ""
    pulse_count: Optional[int] = 0

@router.post("/map")
async def map_to_mitre(request: MitreRequest):
    techniques = get_techniques_for_ioc(
        request.ioc_type,
        request.risk_level,
        request.isp,
        request.pulse_count
    )
    
    tactics = list(set([t["tactic"] for t in techniques]))
    
    return {
        "ioc": request.ioc,
        "techniques": techniques,
        "tactics": tactics,
        "technique_count": len(techniques),
        "mitre_url": "https://attack.mitre.org/"
    }

@router.get("/techniques")
async def list_techniques():
    return {"techniques": list(MITRE_MAPPING.values())}
