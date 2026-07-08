import pytest
from httpx import AsyncClient, ASGITransport
from backend.main import app

@pytest.mark.asyncio
async def test_health():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"

@pytest.mark.asyncio
async def test_root():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/")
    assert r.status_code == 200
    assert r.json()["app"] == "CyberWatch"

@pytest.mark.asyncio
async def test_register():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post("/auth/register", json={
            "username": "testuser99",
            "email": "test99@test.com",
            "password": "test123"
        })
    assert r.status_code == 200
    assert "token" in r.json()

@pytest.mark.asyncio
async def test_login():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/auth/register", json={
            "username": "testlogin99",
            "email": "login99@test.com",
            "password": "test123"
        })
        r = await client.post("/auth/login", json={
            "username": "testlogin99",
            "password": "test123"
        })
    assert r.status_code == 200
    assert "token" in r.json()

@pytest.mark.asyncio
async def test_ioc_history():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/ioc/history")
    assert r.status_code == 200
    assert "iocs" in r.json()

@pytest.mark.asyncio
async def test_cases_list():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/cases/")
    assert r.status_code == 200
    assert "cases" in r.json()
