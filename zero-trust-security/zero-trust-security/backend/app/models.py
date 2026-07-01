"""
SQLAlchemy ORM models.

- User            : registered users of the system
- AccessLog       : every login / access attempt with behavioral features
- SessionRecord   : trust score + decision (Full Access / MFA / Block) per attempt
"""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, ForeignKey
from sqlalchemy.orm import relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    logs = relationship("AccessLog", back_populates="user")


class AccessLog(Base):
    __tablename__ = "access_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))

    # Behavioral parameters
    device = Column(String)
    location = Column(String)
    ip_address = Column(String)
    login_hour = Column(Integer)          # 0-23
    failed_attempts = Column(Integer, default=0)
    is_new_device = Column(Boolean, default=False)
    is_new_location = Column(Boolean, default=False)

    # Result of the trust engine
    trust_score = Column(Float)
    decision = Column(String)             # FULL_ACCESS / MFA_REQUIRED / BLOCKED

    timestamp = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="logs")


class SessionRecord(Base):
    __tablename__ = "session_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    access_log_id = Column(Integer, ForeignKey("access_logs.id"))
    trust_score = Column(Float)
    status = Column(String)               # ACTIVE / MFA_PENDING / BLOCKED / EXPIRED
    created_at = Column(DateTime, default=datetime.utcnow)
