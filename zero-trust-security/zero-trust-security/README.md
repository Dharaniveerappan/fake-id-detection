# Zero Trust Security Model for Secure User Access Control

AI-driven Zero Trust Security System that continuously evaluates user behavior
(device, location, login time, failed attempts) to generate a real-time **trust
score (0-100)** and dynamically enforce access control:

| Trust Score | Decision       |
|-------------|----------------|
| >= 60       | Full Access    |
| 30 - 59     | MFA Required   |
| < 30        | Blocked        |

Built for CS3811 Project Work — Review III.

## Architecture

```
zero-trust-security/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI app & endpoints
│   │   ├── models.py        # SQLAlchemy models (User, AccessLog, SessionRecord)
│   │   ├── schemas.py       # Pydantic request/response schemas
│   │   ├── database.py      # DB connection (Supabase/PostgreSQL or SQLite)
│   │   ├── trust_engine.py  # Isolation Forest based trust scoring
│   │   └── auth.py          # Password hashing
│   ├── data/                # trained model + sample data (auto-created)
│   ├── demo_simulate.py     # simulate normal logins + attack scenarios
│   ├── requirements.txt
│   └── .env.example
└── dashboard/
    └── index.html           # real-time admin dashboard (Chart.js + WebSocket)
```

## Tech Stack

- **Backend:** Python, FastAPI, SQLAlchemy
- **ML Model:** scikit-learn Isolation Forest (anomaly detection -> trust score)
- **Database:** PostgreSQL via Supabase (SQLite fallback for local dev)
- **Dashboard:** HTML + Chart.js + WebSocket (real-time trust score feed)

## Setup

### 1. Backend

```bash
cd backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure the database (Supabase)

Copy `.env.example` to `.env` and paste your Supabase Postgres connection
string (Project Settings -> Database -> Connection string -> URI):

```bash
cp .env.example .env
```

```
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@YOUR_HOST:5432/postgres
```

If you skip this step, the app automatically uses a local `zero_trust.db`
SQLite file — handy for quick testing.

### 3. Run the API

```bash
uvicorn app.main:app --reload
```

API docs (Swagger UI): http://localhost:8000/docs

### 4. Try it out

In another terminal, with the server running:

```bash
python demo_simulate.py
```

This registers a demo user and fires a mix of normal logins and
simulated attacks (brute force, location spoofing, session hijacking) so
you can see trust scores and decisions in real time.

### 5. Open the Admin Dashboard

Just open `dashboard/index.html` in your browser (or serve it with
`python -m http.server` from the `dashboard/` folder). It connects to
`http://localhost:8000` and `ws://localhost:8000/ws/live` by default —
edit those constants at the top of the `<script>` tag if your API runs
elsewhere.

## API Endpoints

| Method | Path                        | Description                              |
|--------|-----------------------------|-------------------------------------------|
| POST   | `/users/register`           | Register a new user                      |
| POST   | `/access/attempt`           | Submit an access attempt -> trust score  |
| GET    | `/access/logs`               | Recent access logs (for dashboard)       |
| GET    | `/access/logs/{username}`    | Access history for one user              |
| GET    | `/dashboard/summary`         | Aggregate stats (counts, avg trust score)|
| WS     | `/ws/live`                   | Real-time push of new access events      |

## Retraining the Model

The Isolation Forest ships pre-trained on synthetic "normal" behaviour so
the API works immediately. To train on your own collected logs:

```python
from app.trust_engine import trust_engine
trust_engine.retrain("path/to/your_logs.csv")   # needs columns:
# login_hour, failed_attempts, is_new_device, is_new_location
```

## Team

| Register Number | Name           |
|------------------|----------------|
| 420722243009     | Dharani V      |
| 420722243008     | Dhanalakshmi R |
| 420722243033     | Narmatha S     |
| 420722243040     | Preethi S      |

Guided by: Mrs. Mullaikodi B
Department of Artificial Intelligence and Data Science — CS3811 Project Work
