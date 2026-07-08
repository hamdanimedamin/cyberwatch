from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta

router = APIRouter(prefix="/auth", tags=["Authentication"])
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET_KEY = "cyberwatch-secret-key"
ALGORITHM = "HS256"
fake_users = {}

class UserRegister(BaseModel):
    username: str
    email: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

def create_token(username: str):
    expire = datetime.utcnow() + timedelta(hours=24)
    return jwt.encode({"sub": username, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)

@router.post("/register")
async def register(user: UserRegister):
    if user.username in fake_users:
        raise HTTPException(status_code=400, detail="Username already exists")
    fake_users[user.username] = {
        "username": user.username,
        "email": user.email,
        "hashed_password": pwd_context.hash(user.password)
    }
    return {"message": "User created successfully", "token": create_token(user.username)}

@router.post("/login")
async def login(user: UserLogin):
    if user.username not in fake_users:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if not pwd_context.verify(user.password, fake_users[user.username]["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"token": create_token(user.username), "username": user.username}
