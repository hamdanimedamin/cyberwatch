from sqlalchemy import Column, Integer, String, DateTime, JSON, Text
from sqlalchemy.sql import func
from ..core.database import Base

class Case(Base):
    __tablename__ = "cases"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String, default="open")
    severity = Column(String, default="medium")
    iocs = Column(JSON, default=[])
    notes = Column(JSON, default=[])
    created_at = Column(DateTime(timezone=True), server_default=func.now())
