from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str


class UserOut(BaseModel):
    id: int
    username: str
    email: EmailStr

    class Config:
        from_attributes = True


class AccessAttempt(BaseModel):
    """Payload sent every time a user tries to log in / access the system."""
    username: str
    device: str
    location: str
    ip_address: str
    login_hour: int
    failed_attempts: int = 0
    is_new_device: bool = False
    is_new_location: bool = False


class TrustResult(BaseModel):
    username: str
    trust_score: float
    decision: str          # FULL_ACCESS / MFA_REQUIRED / BLOCKED
    timestamp: datetime


class AccessLogOut(BaseModel):
    id: int
    user_id: Optional[int]
    device: str
    location: str
    ip_address: str
    login_hour: int
    failed_attempts: int
    is_new_device: bool
    is_new_location: bool
    trust_score: float
    decision: str
    timestamp: datetime

    class Config:
        from_attributes = True
