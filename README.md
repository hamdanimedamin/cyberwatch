# CyberWatch - Threat Intelligence Platform

> Real-time IOC analysis platform powered by AI

## Features

- Multi-source IOC Analysis: AbuseIPDB + AlienVault OTX + VirusTotal
- Composite Risk Scoring: Weighted algorithm across all sources
- AI Analysis: Groq/Llama 3.1 generates expert security insights
- Case Management: Group IOCs into investigation cases
- JWT Authentication: Secure user management

## Tech Stack

- Backend: FastAPI + Python 3.13
- Frontend: React 18 + Vite
- Database: PostgreSQL + Redis (Docker)
- AI: Groq API (Llama 3.1-8b)
- Threat Intel: AbuseIPDB, OTX, VirusTotal
- Auth: JWT

## Quick Start

```bash
# Clone
git clone https://github.com/hamdanimedamin/cyberwatch.git
cd cyberwatch

# Backend
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn sqlalchemy asyncpg pydantic python-dotenv httpx redis python-jose passlib bcrypt websockets

# Configure API keys
cp backend/.env.example backend/.env

# Start databases
docker compose up -d

# Run backend
uvicorn backend.main:app --host 0.0.0.0 --port 8000

# Frontend
cd frontend && npm install && npm run dev
```

## Required API Keys

- AbuseIPDB: https://abuseipdb.com (free)
- AlienVault OTX: https://otx.alienvault.com (free)
- VirusTotal: https://virustotal.com (free)
- Groq: https://console.groq.com (free)

## Author

Mohamed Amin Hamdani
- GitHub: https://github.com/hamdanimedamin
- LinkedIn: https://linkedin.com/in/hamdanimedamin
