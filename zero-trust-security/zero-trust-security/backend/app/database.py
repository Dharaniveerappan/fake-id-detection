"""
Database connection setup.

Reads DATABASE_URL from environment (.env). Point this to your
Supabase PostgreSQL connection string, e.g.:

    DATABASE_URL=postgresql://postgres:<password>@<host>:5432/postgres

If DATABASE_URL is not set, falls back to a local SQLite file so the
project runs out-of-the-box for demos/testing without Supabase.
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./zero_trust.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
