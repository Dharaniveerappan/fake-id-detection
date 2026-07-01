"""
Zero Trust Security Model - FastAPI Backend
=============================================

Endpoints:
  POST /users/register          -> create a user
  POST /access/attempt          -> submit a login/access attempt, get trust score + decision
  GET  /access/logs             -> list recent access logs (admin dashboard feed)
  GET  /access/logs/{username}  -> access history for one user
  GET  /dashboard/summary       -> aggregate stats for the admin dashboard
  WS   /ws/live                 -> real-time push of new access events

Run:
    uvicorn app.main:app --reload
"""

import asyncio
import json
from datetime import datetime
from typing import List

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func

from . import models, schemas
from .database import engine, get_db
from .auth import hash_password
from .trust_engine import trust_engine

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Zero Trust Security Model API",
    description="AI-driven continuous trust scoring & adaptive access control",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------- websocket
class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_text(json.dumps(message, default=str))
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await asyncio.sleep(30)
            await websocket.send_text(json.dumps({"type": "ping"}))
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ------------------------------------------------------------------- users
@app.post("/users/register", response_model=schemas.UserOut)
def register_user(payload: schemas.UserCreate, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(
        (models.User.username == payload.username) | (models.User.email == payload.email)
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username or email already registered")

    user = models.User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


# --------------------------------------------------------------- access log
@app.post("/access/attempt", response_model=schemas.TrustResult)
async def submit_access_attempt(payload: schemas.AccessAttempt, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == payload.username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found. Register first.")

    attempt = payload.dict()
    trust_score = trust_engine.score(attempt)
    decision = trust_engine.decide(trust_score)

    log = models.AccessLog(
        user_id=user.id,
        device=payload.device,
        location=payload.location,
        ip_address=payload.ip_address,
        login_hour=payload.login_hour,
        failed_attempts=payload.failed_attempts,
        is_new_device=payload.is_new_device,
        is_new_location=payload.is_new_location,
        trust_score=trust_score,
        decision=decision,
    )
    db.add(log)
    db.commit()
    db.refresh(log)

    status_map = {
        "FULL_ACCESS": "ACTIVE",
        "MFA_REQUIRED": "MFA_PENDING",
        "BLOCKED": "BLOCKED",
    }
    session_record = models.SessionRecord(
        user_id=user.id,
        access_log_id=log.id,
        trust_score=trust_score,
        status=status_map[decision],
    )
    db.add(session_record)
    db.commit()

    event = {
        "type": "access_event",
        "username": user.username,
        "trust_score": trust_score,
        "decision": decision,
        "location": payload.location,
        "device": payload.device,
        "timestamp": log.timestamp,
    }
    await manager.broadcast(event)

    return schemas.TrustResult(
        username=user.username,
        trust_score=trust_score,
        decision=decision,
        timestamp=log.timestamp,
    )


@app.get("/access/logs", response_model=List[schemas.AccessLogOut])
def get_recent_logs(limit: int = 50, db: Session = Depends(get_db)):
    logs = (
        db.query(models.AccessLog)
        .order_by(models.AccessLog.timestamp.desc())
        .limit(limit)
        .all()
    )
    return logs


@app.get("/access/logs/{username}", response_model=List[schemas.AccessLogOut])
def get_user_logs(username: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return (
        db.query(models.AccessLog)
        .filter(models.AccessLog.user_id == user.id)
        .order_by(models.AccessLog.timestamp.desc())
        .all()
    )


# --------------------------------------------------------------- dashboard
@app.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    total = db.query(func.count(models.AccessLog.id)).scalar() or 0
    full_access = db.query(func.count(models.AccessLog.id)).filter(
        models.AccessLog.decision == "FULL_ACCESS"
    ).scalar() or 0
    mfa = db.query(func.count(models.AccessLog.id)).filter(
        models.AccessLog.decision == "MFA_REQUIRED"
    ).scalar() or 0
    blocked = db.query(func.count(models.AccessLog.id)).filter(
        models.AccessLog.decision == "BLOCKED"
    ).scalar() or 0
    avg_trust = db.query(func.avg(models.AccessLog.trust_score)).scalar() or 0

    return {
        "total_attempts": total,
        "full_access": full_access,
        "mfa_required": mfa,
        "blocked": blocked,
        "average_trust_score": round(float(avg_trust), 2),
        "generated_at": datetime.utcnow(),
    }


@app.get("/")
def root():
    return {"status": "ok", "service": "Zero Trust Security Model API"}
