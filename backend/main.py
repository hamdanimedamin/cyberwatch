from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .routers.auth import router as auth_router
from .routers.ioc import router as ioc_router
from .routers.cases import router as cases_router
from .routers.mitre import router as mitre_router
from .core.database import engine, Base
from .models import ioc, case

app = FastAPI(title="CyberWatch", version="1.0.0", description="Threat Intelligence Platform")

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
async def startup():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("[DB] Tables created!")

app.include_router(auth_router)
app.include_router(ioc_router)
app.include_router(cases_router)
app.include_router(mitre_router)

@app.get("/")
async def root():
    return {"app": "CyberWatch", "version": "1.0.0", "status": "running"}

@app.get("/health")
async def health():
    return {"status": "healthy"}
