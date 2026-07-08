from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # App
    APP_NAME: str = "CyberWatch"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Database
    DATABASE_URL: str = "postgresql+asyncpg://cyberwatch:cyberwatch123@localhost:5432/cyberwatch"
    
    # Redis
    REDIS_URL: str = "redis://localhost:6379"
    
    # API Keys
    OTX_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    GROQ_API_KEY: str = ""
    
    # JWT
    SECRET_KEY: str = "cyberwatch-secret-key-change-in-prod"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    class Config:
        env_file = ".env"

settings = Settings()
